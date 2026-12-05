// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The edge's half of the edge ↔ cell manager link (docs/EDGE_CELLS.md): which app a request is
//! for, the `K_EDGE_INVOKE` message that carries it to the manager, the HTTP answer made of the
//! manager's `K_EDGE_DONE`, and [`Link`], which runs both over the two spark-bmsg rings.
//!
//! The edge builds both request heads (JSON for core modules, postcard `ReqHead` for components)
//! exactly as the gateway does (`spark-gw` `handle_exit`): the manager parses nothing, it picks
//! one by the deploy's kind. Answers mirror the gateway too: the same statuses for the same
//! outcomes, the same `{"error":"<code>"}` bodies for platform errors.

use crate::edge::{ConnRef, Edge, Request};
use crate::http;
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use spark_bmsg::{MsgHdr, OpenIn, OpenPart, Reader, RingError, Writer, APP_NAME_MAX, PART_OPEN, OPEN_PART_MAX, EDGE_BAD, EDGE_BIG, EDGE_COMING, EDGE_DONE_BIG_MAX, EDGE_HEAD_MAX, EDGE_IN_BIG_MAX, EDGE_IN_MAX, EDGE_NAME, EDGE_NO_APP, EDGE_OFF, EDGE_PASS, EDGE_QUOTA, EDGE_RATE, K_EDGE_CERT, K_EDGE_CHECK, K_EDGE_CHECKED, K_EDGE_CERT_DONE, K_EDGE_CSR, K_EDGE_DONE, K_EDGE_INVOKE, K_MORE, K_PART, MSG_HDR, PART_MAX};
use spark_proto::cont::{Assembly, Push};
use spark_proto::{ReqHead, RespHead};

/// An HTTP answer: status, header fields, body.
pub type Answer = (u16, Vec<(String, String)>, Vec<u8>);

/// The app a request is for: the single label before `.domain` in `host` (`:port` and a trailing
/// dot ignored, the domain compared without regard to case, as `spark-serve` `route`). `api` is
/// the platform's, not an app. The label must be 1..=63 of `a-z 0-9 -`: lowercase, which
/// `http::Head::host` always is.
pub fn app_of<'a>(host: &'a str, domain: &str) -> Option<&'a str> {
    let h = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    let h = h.trim_end_matches('.');
    let d = domain.trim_end_matches('.');
    if !h.is_ascii() || d.is_empty() || h.len() <= d.len() + 1 {
        return None;
    }
    let cut = h.len() - d.len() - 1;
    if h.as_bytes()[cut] != b'.' || !h[cut + 1..].eq_ignore_ascii_case(d) {
        return None;
    }
    let label = &h[..cut];
    let ok = (1..=APP_NAME_MAX).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    (ok && label != "api").then_some(label)
}

/// A platform error as the gateway sends it (`spark-gw` `HttpOut::platform`): the code in
/// `X-Uno-Spark-Error` and in a JSON body `{"error":"<code>"}`.
pub fn platform(status: u16, code: &str) -> Answer {
    let body = serde_json::to_vec(&serde_json::json!({ "error": code })).unwrap_or_default();
    (status, vec![("X-Uno-Spark-Error".into(), code.into()), ("Content-Type".into(), "application/json".into())], body)
}

/// An admin answer of the demo's entry.
fn admin_json(v: &serde_json::Value) -> Answer {
    (200, vec![("Content-Type".into(), "application/json".into()), ("Cache-Control".into(), "no-store".into())], serde_json::to_vec(v).unwrap_or_default())
}

/// The demo's own host by name (`dom`, `www.dom`, either with a port): `Some(true)` the apex,
/// `Some(false)` www, `None` another.
fn demo_host(host: &str, dom: &str) -> Option<bool> {
    let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    let host = host.trim_end_matches('.');
    if host.eq_ignore_ascii_case(dom) {
        return Some(true);
    }
    let www = host.len() == dom.len() + 4 && host.is_char_boundary(4) && host[..4].eq_ignore_ascii_case("www.") && host[4..].eq_ignore_ascii_case(dom);
    www.then_some(false)
}

/// A request from the demo's own pages, or from no page at all (curl): its `Origin`, if any, is
/// `https://dom` or `https://www.dom` (any port), its `Sec-Fetch-Site`, if any, is not another
/// site's.
fn same_site(headers: &[(String, String)], dom: &str) -> bool {
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    if let Some(o) = get("origin") {
        let Some(h) = o.get(..8).filter(|s| s.eq_ignore_ascii_case("https://")).map(|_| &o[8..]) else { return false };
        if demo_host(h.trim_end_matches('/'), dom).is_none() {
            return false;
        }
    }
    !matches!(get("sec-fetch-site"), Some(s) if s != "same-origin" && s != "same-site" && s != "none")
}

/// Request header fields the app does not get: hop-by-hop ones (as `spark-serve` drops them) and
/// the ones only the platform's own timers may set (`spark-serve` `timers.rs`).
fn withheld(name: &str) -> bool {
    http::hop_by_hop(name) || name.starts_with("x-uno-spark-timer") || name == "x-uno-spark-attempt"
}

/// The `K_EDGE_INVOKE` for request `inv` (not 0) to app `app`. Returns the header (`len` already
/// counts the body) and the payload **without the body**: the name in [`EDGE_NAME`] bytes, the
/// JSON head, the postcard head. The body follows as a second piece:
/// `writer.put(&hdr, &[&head, &req.body])`. `Err`: the answer to give at once, nothing is sent
/// (a name that cannot be one, 404; heads over [`EDGE_HEAD_MAX`], 431; more than
/// [`EDGE_IN_BIG_MAX`] in all, 413). A message of more than [`EDGE_IN_MAX`] does not fit one ring
/// message: [`Link::send`] sends it in parts.
pub fn invoke_msg(inv: u64, app: &str, req: &Request) -> Result<(MsgHdr, Vec<u8>), Answer> {
    if app.is_empty() || app.len() > APP_NAME_MAX || app.bytes().any(|b| b == 0) {
        return Err(platform(404, "not_found"));
    }
    if req.head.headers.len() > spark_proto::MAX_PAIRS {
        return Err(platform(431, "too_many_headers"));
    }
    let headers: Vec<(String, String)> = req.head.headers.iter().filter(|(k, _)| !withheld(k)).cloned().collect();
    let url = format!("https://{}{}", req.head.host, req.head.path);
    // as spark-gw: `json!({"method","url","headers"}).to_string()` (keys sorted: no preserve_order)
    let json = serde_json::to_vec(&serde_json::json!({ "method": req.head.method, "url": url, "headers": headers })).unwrap_or_default();
    let pc = spark_proto::head_to_bytes(&ReqHead { method: req.head.method.clone(), url, headers });
    if json.len() > EDGE_HEAD_MAX || pc.len() > EDGE_HEAD_MAX {
        return Err(platform(431, "too_many_headers"));
    }
    let total = EDGE_NAME + json.len() + pc.len() + req.body.len();
    if total > EDGE_IN_BIG_MAX {
        return Err(platform(413, "too_large"));
    }
    let mut head = Vec::with_capacity(EDGE_NAME + json.len() + pc.len());
    head.extend_from_slice(app.as_bytes());
    head.resize(EDGE_NAME, 0);
    head.extend_from_slice(&json);
    head.extend_from_slice(&pc);
    let mut h = MsgHdr::new(K_EDGE_INVOKE, total);
    h.inv = inv;
    h.a = json.len() as u64;
    h.b = pc.len() as u64;
    Ok((h, head))
}

/// `spark_proto::Outcome` by its index (postcard's variant number; a test holds them equal).
const OK: u64 = 0;
const CPU_LIMIT: u64 = 2;
const WALL_LIMIT: u64 = 3;
const OOM: u64 = 4;
const UNAVAILABLE: u64 = 7;

/// Status and header fields of an app's answer: a postcard `RespHead` from a component, JSON
/// `{"status","headers"}` from a core module (`spark-gw` `response_head`: a status outside
/// 100..=599 is 200, `headers` that are not a list of string pairs are none). `None`: not a head.
fn response_head(head: &[u8], component: bool) -> Option<(u16, Vec<(String, String)>)> {
    if component {
        let h: RespHead = spark_proto::head_from_bytes(head)?;
        return Some((if (100..=599).contains(&h.status) { h.status } else { 200 }, h.headers));
    }
    let h: serde_json::Value = serde_json::from_slice(head).ok()?;
    let status = h.get("status").and_then(|s| s.as_u64()).filter(|s| (100..=599).contains(s)).unwrap_or(200) as u16;
    let headers = h.get("headers").and_then(|x| serde_json::from_value::<Vec<(String, String)>>(x.clone()).ok()).unwrap_or_default();
    Some((status, headers))
}

/// The HTTP answer for a `K_EDGE_DONE` and its payload (as `spark-gw` turns an invocation's end
/// into one). Never panics, whatever the manager sent.
pub fn answer(h: &MsgHdr, payload: &[u8]) -> Answer {
    answer_owned(h, payload.to_vec())
}

/// [`answer`] of a payload that is the caller's to give: the body stays in its buffer (an answer
/// of 10 MiB is not copied once more).
pub fn answer_owned(h: &MsgHdr, mut payload: Vec<u8>) -> Answer {
    if h.kind != K_EDGE_DONE || payload.len() != h.len as usize || h.c as usize > payload.len() {
        return platform(502, "bad_response");
    }
    match h.a {
        OK if payload.is_empty() => platform(500, "crashed"), // ended well without an answer
        OK => {
            let component = match h.b {
                0 => false,
                1 => true,
                _ => return platform(502, "bad_response"),
            };
            match response_head(&payload[..h.c as usize], component) {
                // a final answer cannot be 1xx: the client would wait for another one
                Some((status, _)) if status < 200 => platform(502, "bad_response"),
                Some((status, mut headers)) => {
                    // the platform's word is never an app's (audit 4.12: a demo runner's guest
                    // could name its own stop and be journaled for it)
                    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("x-uno-spark-error"));
                    payload.drain(..h.c as usize);
                    (status, headers, payload)
                }
                None => platform(502, "bad_response"),
            }
        }
        CPU_LIMIT => platform(503, "cpu_limit"),
        WALL_LIMIT => platform(504, "wall_limit"),
        OOM => platform(500, "oom"),
        UNAVAILABLE => platform(503, "unavailable"),
        EDGE_NO_APP => platform(404, "not_found"),
        EDGE_BAD => platform(400, "bad_request"),
        EDGE_OFF => platform(403, "disabled"), // not served at the entry (the gateway's policy)
        // the account's requests a second at the entry; as spark-serve, with Retry-After
        EDGE_RATE => {
            let mut a = platform(429, "rate_limited");
            a.1.push(("Retry-After".into(), alloc::format!("{}", h.b.clamp(1, 60))));
            a
        }
        EDGE_QUOTA => platform(429, "limit_exhausted"), // the calls the gateway granted are used up
        // not here yet: the gateway is bringing it back after the node's reboot (CONTROL_CHANNEL §12)
        EDGE_COMING => {
            let mut a = platform(503, "unavailable");
            a.1.push(("Retry-After".into(), alloc::format!("{}", h.b.clamp(1, 60))));
            a
        }
        EDGE_BIG => platform(413, "too_large"), // a body over what the app's plan takes
        _ => platform(500, "crashed"),
    }
}

/// The first part of an answer in parts (`h`: its `K_PART`, offset 0; `p`: its bytes) as an
/// answer the edge can start writing: an `Ok` `K_EDGE_DONE` for this request with a head the edge
/// takes (as [`answer_owned`] would) whole in this part. (status, header fields, the body's
/// length, where the body starts in `p`). `None`: anything else — the parts are gathered whole
/// and [`answer_owned`] says what they make.
fn stream_head(h: &MsgHdr, p: &[u8]) -> Option<(u16, Vec<(String, String)>, usize, usize)> {
    let (inner, rest) = p.split_first_chunk::<MSG_HDR>()?;
    let inner = MsgHdr::from_bytes(inner);
    let (len, c) = (inner.len as usize, inner.c as usize);
    if !inner.valid_for_edge_whole() || inner.inv != h.inv || inner.a != OK || MSG_HDR + len != h.b as usize || c == 0 || rest.len() < c {
        return None;
    }
    let component = match inner.b {
        0 => false,
        1 => true,
        _ => return None,
    };
    match response_head(&rest[..c], component)? {
        (status, _) if status < 200 => None,
        (status, headers) => Some((status, headers, len - c, MSG_HDR + c)),
    }
}

/// The first part of an answer of unknown length (`h`: its `K_PART` at offset 0, `p`: its bytes):
/// an `Ok` `K_EDGE_DONE` for this request with `spark_bmsg::EDGE_DONE_OPEN` and its head whole, a
/// head the edge takes (as [`answer_owned`] would). (status, header fields, where the body starts
/// in `p`). `None`: anything else.
fn open_head(h: &MsgHdr, p: &[u8]) -> Option<(u16, Vec<(String, String)>, usize)> {
    let (inner, rest) = p.split_first_chunk::<MSG_HDR>()?;
    let inner = MsgHdr::from_bytes(inner);
    let c = inner.c as usize;
    if !inner.valid_for_edge_open() || inner.inv != h.inv || rest.len() < c {
        return None;
    }
    match response_head(&rest[..c], inner.b == 1)? {
        (status, _) if status < 200 => None,
        (status, headers) => Some((status, headers, MSG_HDR + c)),
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LinkStats {
    /// requests queued for the manager
    pub to_cells: u64,
    /// `K_EDGE_DONE`s read (whether or not their connection was still there)
    pub from_cells: u64,
    /// requests answered 503 because the ring to the manager was full
    pub cells_full: u64,
    /// answered 404 here: the host names no app
    pub no_app: u64,
    /// answered 413/431 here: too large for a cell
    pub too_big: u64,
    /// answers for connections that are gone (timed out, closed) or for requests never sent
    pub stale: u64,
    /// messages from the manager that are not a valid `K_EDGE_DONE` or `K_EDGE_CERT`
    pub bad_msgs: u64,
    /// certificate chains the manager passed on (`K_EDGE_CERT`)
    pub certs: u64,
    /// requests sent / answers received in parts (multi-part ring transfers)
    pub parts_out: u64,
    pub parts_in: u64,
    /// answered 503 here: no room among the large bodies in flight ([`Link::big_max`])
    pub big_full: u64,
    /// transfers in parts given up because nobody waits for them any more (the client went, the
    /// edge answered 504): the manager told to stop, their room freed at once
    pub gone: u64,
    /// requests with a large body asked about by their head (`K_EDGE_CHECK`), and of them refused
    /// before their body was read (here: no app in the host; or by the manager, `K_EDGE_CHECKED`)
    pub checks: u64,
    pub early: u64,
    /// checks the manager let pass (`EDGE_PASS`): the body came in at full speed
    pub passed: u64,
    /// answers in parts written to their client as the parts came (of `parts_in`), and of them
    /// those cut short — the manager ended the request or sent a part that does not follow, after
    /// the head was out: the connection is dropped (`Edge::cut`)
    pub streamed: u64,
    pub cut: u64,
    /// answers of unknown length (streams, `spark_bmsg::PART_OPEN`) begun, and the most bytes one
    /// of them held on the edge not yet written to its client ([`OPEN_AHEAD`] + a part at most)
    pub open: u64,
    pub open_peak: usize,
    /// a ring position no correct manager publishes was seen: the link is off for good
    pub broken: bool,
}

/// A request on its way to the manager in parts: the bytes of the transfer are the request's own
/// `K_EDGE_INVOKE` header, its head (name, JSON head, postcard head) and its body. One part is in
/// the ring at most; the next goes when the manager says `K_MORE`.
struct Sending {
    inner: [u8; MSG_HDR],
    head: Vec<u8>,
    body: Vec<u8>,
    /// bytes of the transfer put in the ring
    at: usize,
    /// the manager asked for the next part and the ring had no room for it yet
    go: bool,
}

impl Sending {
    fn total(&self) -> usize {
        MSG_HDR + self.head.len() + self.body.len()
    }

    /// The piece `off .. off + n` of the transfer.
    fn piece(&self, off: usize, n: usize) -> [&[u8]; 3] {
        let cut = |s: &'_ [u8], start: usize| -> (usize, usize) {
            let lo = off.saturating_sub(start).min(s.len());
            let hi = (off + n).saturating_sub(start).min(s.len());
            (lo, hi)
        };
        let (a0, a1) = cut(&self.inner, 0);
        let (b0, b1) = cut(&self.head, MSG_HDR);
        let (c0, c1) = cut(&self.body, MSG_HDR + self.head.len());
        [&self.inner[a0..a1], &self.head[b0..b1], &self.body[c0..c1]]
    }
}

/// An answer on its way from the manager in parts that the edge writes to its client as the parts
/// come: its connection, the transfer's length and the offset of its next part; `owed`:
/// the `K_MORE` for that part waits for room in [`Link::big_max`].
struct Stream {
    conn: ConnRef,
    total: usize,
    next: usize,
    owed: bool,
    /// an answer of unknown length (`spark_bmsg::PART_OPEN`): `next` is its transfer's next
    /// offset, `total` unused, and it asked for that part while it does not owe the word
    /// ([`Stream::open_in`]). (No room of its own: a stream takes no more of the edge's heap than
    /// an answer of known length does.)
    open: bool,
}

impl Stream {
    /// Where an answer of unknown length stands.
    fn open_in(&self) -> OpenIn {
        OpenIn { next: self.next as u64, asked: !self.owed }
    }

    fn set_open(&mut self, o: OpenIn) {
        (self.next, self.owed) = (o.next as usize, !o.asked);
    }
}

/// An answer of unknown length (a stream) has its next part asked for only while its connection
/// holds less than this of it not yet written (plaintext and TLS): with a part of at most
/// `spark_bmsg::OPEN_PART_MAX` on its way, the edge holds less than `OPEN_AHEAD +
/// OPEN_PART_MAX` (+ the chunks' framing) of one stream, however slowly its client reads — the
/// rest waits in the manager (one window) and at its source (TCP), not here.
pub const OPEN_AHEAD: usize = 64 << 10;

/// The room of [`Link::big_max`] the next parts of answers being written leave to the first parts
/// of answers yet to begin (or a quarter of `big_max`, if less): 16 answers may begin at once.
pub const START_ROOM: usize = 16 * PART_MAX;

/// Past half of [`Link::big_max`] taken, the next part of an answer is asked for only while its
/// connection holds less than this of it not yet sent: the answer goes at its client's pace (the
/// cell waits for it), so clients that read slowly or not at all cannot fill the room the others
/// need. Below half, the next part is asked for at once (the cell is let go sooner).
pub const AHEAD: usize = 2 * PART_MAX;

/// Large bodies in flight at once, in bytes, by default: bodies the edge is reading from clients,
/// requests being sent in parts, answers being gathered, and what the edge has still to write to
/// its clients — one budget with the edge's (`edge::BIG_MAX`). Past it a new large request is
/// answered 503, a new large answer with no room for its first part is refused (the manager ends
/// the request) and the next part of an answer being written waits for room: the edge PD's heap
/// (128 MiB) holds every one of them.
pub use crate::edge::BIG_MAX;

/// The two rings to the cell manager and the requests in flight. The PD calls [`Link::send`]
/// with the edge's new requests and [`Link::receive`] every round; each says whether the manager
/// must be notified.
pub struct Link {
    tx: Writer,
    rx: Reader,
    /// request number → its connection and when it was sent (ms)
    pending: BTreeMap<u64, (ConnRef, u64)>,
    next_inv: u64,
    domain: String,
    /// a request is forgotten this long after it was sent (the edge has answered 504 long before)
    keep_ms: u64,
    /// chains from the manager not yet taken by [`Link::take_certs`]: (number, payload)
    certs: Vec<(u64, Vec<u8>)>,
    /// requests on their way to the manager in parts
    sending: BTreeMap<u64, Sending>,
    /// the room of `big_max` a request with a large body holds from when it is sent until its
    /// answer starts (or it ends): its own body while it goes in parts, then room for an answer
    /// as large — so an upload let in later cannot take the room its echo needs
    rooms: BTreeMap<u64, usize>,
    /// answers on their way from the manager in parts, gathered whole (one whose first part does
    /// not make a head the edge can send)
    gather: BTreeMap<u64, Assembly>,
    /// answers on their way from the manager in parts, written as they come
    streams: BTreeMap<u64, Stream>,
    /// `K_MORE`s the ring had no room for yet: (request, next offset, stop)
    words: Vec<(u64, usize, bool)>,
    /// requests in parts given up (the client went) whose `K_PART` abort found no room yet
    aborts: Vec<u64>,
    /// [`BIG_MAX`], or less for a test
    pub big_max: usize,
    pub stats: LinkStats,
    /// The public demo's entry (docs/DEMO_NODE.md §1): `None` on a node behind a gateway.
    pub demo: Option<crate::demo::Demo>,
    /// demo runs sent to their runner, by request number
    runs: BTreeMap<u64, crate::demo::Run>,
}

/// Messages read from the manager per round at most (the rest wait for the next round).
const DONE_PER_ROUND: usize = 256;

impl Link {
    /// # Safety
    /// `to_mgr` and `from_mgr` each point to `spark_bmsg::RING_HDR + cap` bytes, mapped
    /// read-write for as long as the `Link` lives, 8-byte aligned, `cap` a power of two
    /// (spark-bmsg `Writer::new`). The edge is the only writer of `to_mgr` and the only reader
    /// of `from_mgr`.
    pub unsafe fn new(to_mgr: *mut u8, from_mgr: *mut u8, cap: usize, domain: &str, keep_ms: u64) -> Link {
        Link {
            // SAFETY: the caller's contract
            tx: unsafe { Writer::new(to_mgr, cap) },
            rx: unsafe { Reader::new(from_mgr, cap) },
            pending: BTreeMap::new(),
            next_inv: 1,
            domain: domain.into(),
            keep_ms,
            certs: Vec::new(),
            sending: BTreeMap::new(),
            rooms: BTreeMap::new(),
            gather: BTreeMap::new(),
            streams: BTreeMap::new(),
            words: Vec::new(),
            aborts: Vec::new(),
            big_max: BIG_MAX,
            stats: LinkStats::default(),
            demo: None,
            runs: BTreeMap::new(),
        }
    }

    /// The node key's certificate request for the manager (`K_EDGE_CSR`). `Some(true)`: queued,
    /// notify the manager; `Some(false)`: no room now, try again next round; `None`: it can never
    /// go (too large, empty, or the link is broken).
    pub fn send_csr(&mut self, csr: &[u8]) -> Option<bool> {
        if self.stats.broken || csr.is_empty() || csr.len() > spark_bmsg::EDGE_CSR_MAX {
            return None;
        }
        match self.tx.put(&MsgHdr::new(K_EDGE_CSR, csr.len()), &[csr]) {
            Ok(q) => Some(q),
            Err(RingError::TooBig) => None,
            Err(RingError::PeerBroken) => {
                self.stats.broken = true;
                None
            }
        }
    }

    /// The certificate chains the manager passed on since the last call: (number, payload as
    /// `spark_bmsg::chain_encode` makes it). Answer each with [`Link::cert_done`].
    pub fn take_certs(&mut self) -> Vec<(u64, Vec<u8>)> {
        core::mem::take(&mut self.certs)
    }

    /// What became of chain `inv` (`spark_bmsg::CERT_OK`…). `true`: notify the manager. A full
    /// ring drops the answer: the manager's count stays as it was, the gateway sees no change.
    pub fn cert_done(&mut self, inv: u64, code: u64) -> bool {
        let mut h = MsgHdr::new(K_EDGE_CERT_DONE, 0);
        h.inv = inv;
        h.a = code;
        match self.tx.put(&h, &[]) {
            Ok(q) => q,
            Err(RingError::TooBig) => false,
            Err(RingError::PeerBroken) => {
                self.stats.broken = true;
                false
            }
        }
    }

    /// Requests in flight (answers being written as their parts come among them).
    pub fn in_flight(&self) -> usize {
        self.pending.len() + self.streams.len()
    }

    fn refuse(&mut self, edge: &mut Edge, c: ConnRef, a: Answer) {
        edge.respond_with(c, a.0, &a.1, &a.2);
    }

    /// A refusal from the link for a request: a demo run's as the visitor's JSON (§1.4).
    fn refuse_run(&mut self, edge: &mut Edge, c: ConnRef, run: &Option<crate::demo::Run>, a: Answer) {
        match (run, self.demo.as_mut()) {
            (Some(r), Some(d)) => {
                let (st, hd, body) = d.finish(r, a.0, &a.1, &a.2, edge.now_us());
                edge.respond_owned(c, st, &hd, body);
            }
            _ => self.refuse(edge, c, a),
        }
    }

    /// The demo's own addresses on the domain itself (docs/DEMO_NODE.md §1.1): `POST /run` checked
    /// here and turned into the call of its runner `run-<lang>`; `/admin/…` answered here; a shared app's
    /// paths (`/wall…`, `/draw…`: [`crate::demo::Shared`]) to that app, the rest of `D` and `www.D` to `www`.
    /// `None`: answered here already.
    /// Anything else (and every request on a node without the demo) goes on as it came.
    fn demo_front(&mut self, edge: &mut Edge, mut r: Request) -> Option<(Request, Option<crate::demo::Run>)> {
        use crate::demo::{refusal, Limit, Refusal, Shared};
        // runs on their way: in all, and from this address
        let runs = (self.runs.len(), self.runs.values().filter(|x| x.ip == r.peer.0).count());
        let Some(d) = self.demo.as_mut() else { return Some((r, None)) };
        let dom = self.domain.trim_end_matches('.');
        let host = r.head.host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(r.head.host.as_str(), |(h, _)| h);
        let host = host.trim_end_matches('.');
        let apex = host.eq_ignore_ascii_case(dom);
        let www = host.len() == dom.len() + 4 && host.is_char_boundary(4) && host[..4].eq_ignore_ascii_case("www.") && host[4..].eq_ignore_ascii_case(dom);
        if !apex && !www {
            // the demo node has no direct addresses: every app only through the entry's paths
            // with their limits and journal
            self.stats.no_app += 1;
            let a = platform(404, "not_found");
            edge.respond_owned(r.conn, a.0, &a.1, a.2);
            return None;
        }
        // what the entry sets for the apps is never the visitor's
        r.head.headers.retain(|(k, _)| !k.starts_with("x-demo-"));
        let path = r.head.path.split('?').next().unwrap_or("");
        let (now_ms, ip) = (edge.now_ms(), r.peer.0);
        let answer = |edge: &mut Edge, r: &Request, a: (u16, Vec<(String, String)>, Vec<u8>)| {
            edge.respond_owned(r.conn, a.0, &a.1, a.2);
        };
        if apex && path == "/run" {
            let refused = |d: &crate::demo::Demo, f: &Refusal, lang: Option<&str>, n: usize| d.refusal(f, lang, n);
            if let Err(f) = d.admit(ip, now_ms, r.body.len()) {
                answer(edge, &r, refused(d, &f, None, r.body.len()));
                return None;
            }
            if r.head.method != "POST" {
                answer(edge, &r, refused(d, &Refusal { status: 400, limit: Limit::BadRequest, retry_after_s: 0 }, None, 0));
                return None;
            }
            // another site's page may not spend its visitors' runs here: its
            // Origin or Sec-Fetch-Site says so; JSON only, so a form cannot post one either
            if !same_site(&r.head.headers, dom) {
                answer(edge, &r, refused(d, &Refusal { status: 403, limit: Limit::CrossSite, retry_after_s: 0 }, None, 0));
                return None;
            }
            let ct = r.head.headers.iter().find(|(k, _)| k == "content-type").map_or("", |(_, v)| v.as_str());
            if !ct.get(..16).is_some_and(|t| t.eq_ignore_ascii_case("application/json")) {
                answer(edge, &r, refused(d, &Refusal { status: 415, limit: Limit::ContentType, retry_after_s: 0 }, None, 0));
                return None;
            }
            return match d.parse(ip, now_ms, &r.body) {
                Err((f, lang, n)) => {
                    answer(edge, &r, refused(d, &f, lang.as_deref(), n));
                    None
                }
                Ok((lang, app, code)) => {
                    // the node's runs at once and this address's (the pool's room, §2.7)
                    if let Err(f) = d.take_run(ip, now_ms, runs.0, runs.1) {
                        answer(edge, &r, refused(d, &f, Some(&lang), 0));
                        return None;
                    }
                    let (app, headers, run) = d.start(ip, lang, app, code.as_bytes(), r.at_us, edge.now_us());
                    r.head.host = format!("{app}.{dom}");
                    r.head.path = "/run".into();
                    r.head.headers = headers;
                    r.head.body_len = code.len();
                    r.head.chunked = false;
                    r.body = code.into_bytes();
                    Some((r, Some(run)))
                }
            };
        }
        if apex && path.starts_with("/admin/") {
            let auth = r.head.headers.iter().find(|(k, _)| k == "authorization").map(|(_, v)| v.as_str());
            if d.is_admin(auth) {
                if r.head.method == "GET" {
                    if let Some(v) = d.admin(&r.head.path, now_ms) {
                        answer(edge, &r, admin_json(&v));
                        return None;
                    }
                }
                if r.head.method == "POST" {
                    // a shared app's buttons (audit 4.12 P1-5; /draw/ 4.12): `freeze`/`unfreeze` stop or open all its
                    // writes here; `clear`, and any word with a query (one of its rooms), go to the app itself
                    // as `/<name>/api/admin/<word>?<query>` with `x-demo-admin: <word>` — only the entry sets it
                    let button = path.strip_prefix("/admin/").and_then(|p| p.split_once('/')).and_then(|(n, w)| Shared::by_name(n).map(|s| (s, w)));
                    let button = button.and_then(|(s, w)| ["freeze", "unfreeze", "clear", "pin", "unpin", "stats"].into_iter().find(|k| *k == w).map(|w| (s, w)));
                    if let Some((s, word)) = button {
                        let query = r.head.path.split_once('?').map(|(_, q)| String::from(q));
                        if query.is_none() && (word == "freeze" || word == "unfreeze") {
                            d.set_frozen(s, word == "freeze");
                            answer(edge, &r, admin_json(&serde_json::json!({ "app": s.name(), "frozen": d.is_frozen(s), format!("{}_frozen", s.name()): d.is_frozen(s) })));
                            return None;
                        }
                        r.head.host = format!("{}.{dom}", s.name());
                        r.head.path = format!("/{}/api/admin/{word}{}", s.name(), query.map_or(String::new(), |q| format!("?{q}")));
                        r.head.headers.retain(|(k, _)| k != "authorization");
                        r.head.headers.push(("x-demo-admin".into(), word.into()));
                        return Some((r, None));
                    }
                    if path == "/admin/maintenance" {
                        // to Ubuntu for a deploy without the BMC (cutover review 4.12 P0-2): the PD puts
                        // the word in its diag page with its next status line (5 s), the manager the rest
                        d.maintenance = true;
                        answer(edge, &r, admin_json(&serde_json::json!({ "maintenance": true, "reset_within_s": 15 })));
                        return None;
                    }
                }
            } else {
                d.admin_refused(ip, now_ms);
            }
            let a = platform(404, "not_found");
            edge.respond_owned(r.conn, a.0, &a.1, a.2);
            return None;
        }
        let shared = if apex { Shared::of_path(path) } else { None };
        let read = r.head.method == "GET" || r.head.method == "HEAD";
        let cap = shared.map_or(d.lim.page_body_max, |s| d.lim.shared(s).body_max);
        if r.body.len() > cap {
            answer(edge, &r, refusal(&Refusal { status: 413, limit: Limit::TooLarge, retry_after_s: 0 }, &d.lim, &d.langs, None, 0));
            return None;
        }
        if let Some(s) = shared.filter(|_| !read) {
            // a shared app's writes come from its own page (REVIEW-DRAW-ABUSE §1.4): JSON, which a form cannot send
            // without a preflight, and no other site's Origin or Sec-Fetch-Site — refused here, before the app
            let ct = r.head.headers.iter().find(|(k, _)| k == "content-type").map_or("", |(_, v)| v.as_str());
            let f = if !same_site(&r.head.headers, dom) {
                Some((403, Limit::SharedCrossSite(s)))
            } else if !ct.get(..16).is_some_and(|t| t.eq_ignore_ascii_case("application/json")) {
                Some((415, Limit::SharedContentType(s)))
            } else {
                None
            };
            if let Some((status, limit)) = f {
                d.count(limit.code());
                answer(edge, &r, refusal(&Refusal { status, limit, retry_after_s: 0 }, &d.lim, &d.langs, None, 0));
                return None;
            }
        }
        let admitted = match shared {
            Some(s) if !read => d.shared_admit(s, ip, now_ms),
            Some(s) => d.shared_read_admit(s, ip, now_ms),
            None => d.page_admit(ip, now_ms),
        };
        if let Err(f) = admitted {
            answer(edge, &r, refusal(&f, &d.lim, &d.langs, None, 0));
            return None;
        }
        if shared.is_some() && !read {
            // the writer's id for the shared apps alone: keyed, not the address
            r.head.headers.push(("x-demo-client".into(), d.client_id(ip)));
        }
        let app = shared.map_or("www", |s| s.name());
        r.head.host = format!("{app}.{dom}");
        Some((r, None))
    }

    /// The edge's new requests: each to the manager, or answered here at once (no such app 404,
    /// too large 413/431, ring full or link broken 503). `true`: notify the manager.
    pub fn send(&mut self, edge: &mut Edge, reqs: Vec<Request>) -> bool {
        let mut notify = self.send_checks(edge);
        for r in reqs {
            let Some((r, run)) = self.demo_front(edge, r) else { continue };
            let Some(app) = app_of(&r.head.host, &self.domain) else {
                self.stats.no_app += 1;
                self.refuse_run(edge, r.conn, &run, platform(404, "not_found"));
                continue;
            };
            if self.stats.broken {
                self.refuse_run(edge, r.conn, &run, platform(503, "unavailable"));
                continue;
            }
            let inv = self.next_inv;
            let (h, head) = match invoke_msg(inv, app, &r) {
                Ok(m) => m,
                Err(a) => {
                    self.stats.too_big += 1;
                    self.refuse_run(edge, r.conn, &run, a);
                    continue;
                }
            };
            // More than one ring message: in parts, the first now (it holds both heads whole —
            // the manager admits the request by it), the rest as the manager asks for them.
            let big = h.len as usize > EDGE_IN_MAX;
            if big && self.big(edge) + r.body.len() > self.big_max {
                self.stats.big_full += 1;
                self.refuse_run(edge, r.conn, &run, platform(503, "unavailable"));
                continue;
            }
            let r_len = r.body.len();
            let put = if big {
                let s = Sending { inner: h.to_bytes(), head, body: r.body, at: 0, go: false };
                let n = s.total().min(PART_MAX);
                let put = self.tx.put(&spark_bmsg::part(inv, s.total(), 0, n), &s.piece(0, n));
                if put == Ok(true) {
                    self.stats.parts_out += 1;
                    self.sending.insert(inv, Sending { at: n, ..s });
                }
                put
            } else {
                self.tx.put(&h, &[&head, &r.body])
            };
            match put {
                Ok(true) => {
                    self.next_inv += 1;
                    self.pending.insert(inv, (r.conn, edge.now_ms()));
                    if let Some(run) = run {
                        self.runs.insert(inv, run);
                    }
                    if big {
                        self.rooms.insert(inv, r_len);
                    }
                    self.stats.to_cells += 1;
                    notify = true;
                }
                Ok(false) => {
                    self.stats.cells_full += 1;
                    self.refuse_run(edge, r.conn, &run, platform(503, "unavailable"));
                }
                Err(RingError::TooBig) => {
                    self.stats.too_big += 1;
                    self.refuse_run(edge, r.conn, &run, platform(413, "too_large"));
                }
                Err(RingError::PeerBroken) => {
                    self.stats.broken = true;
                    self.refuse_run(edge, r.conn, &run, platform(503, "unavailable"));
                }
            }
        }
        edge.held = self.held();
        notify
    }

    /// The heads of requests whose large body is still being read: one with no app in
    /// its host is refused here at once (404, as [`Link::send`] would after the upload); the
    /// others are asked about (`K_EDGE_CHECK`) — the manager answers only a refusal, which
    /// [`Link::receive`] gives to the client before the rest of the body is read. A check the ring
    /// has no room for is dropped: that request is admitted after its upload, as before.
    fn send_checks(&mut self, edge: &mut Edge) -> bool {
        let mut notify = false;
        for c in edge.take_checks() {
            // the demo's entry bounds a body by its own addresses, not by an app's plan (audit
            // 4.12 P0-2: a run over 16 KiB got 404 here, www took 10 MiB): `/run` up to its
            // `body_max`, the wall and the rest their own; another host 404 — all at once
            if let Some(d) = self.demo.as_ref() {
                let dom = self.domain.trim_end_matches('.');
                let path = c.path.split('?').next().unwrap_or("");
                let a = match demo_host(&c.host, dom) {
                    None => Some(platform(404, "not_found")),
                    // a chunked body past BODY_FREE: once passed it would be read up to the edge's 10 MiB, holding
                    // big-body room at the slowest rate for minutes (an abuse review: two addresses took all
                    // of it). The demo's pages and `curl -d` send Content-Length; this one is refused now
                    Some(_) if c.chunked => Some(platform(411, "length_required")),
                    Some(apex) => {
                        let (cap, limit) = if apex && path == "/run" {
                            (d.lim.body_max, crate::demo::Limit::CodeTooLarge)
                        } else if let Some(s) = apex.then(|| crate::demo::Shared::of_path(path)).flatten() {
                            (d.lim.shared(s).body_max, crate::demo::Limit::TooLarge)
                        } else {
                            (d.lim.page_body_max, crate::demo::Limit::TooLarge)
                        };
                        (c.body_len > cap).then(|| d.refusal(&crate::demo::Refusal { status: 413, limit, retry_after_s: 0 }, None, c.body_len))
                    }
                };
                match a {
                    Some(a) => {
                        if edge.refuse_early(c.id, a.0, &a.1, &a.2) {
                            self.stats.early += 1;
                        }
                    }
                    // within its bound: read on at full speed (the run is checked whole)
                    None => {
                        if edge.pass_check(c.id) {
                            self.stats.passed += 1;
                        }
                    }
                }
                continue;
            }
            let Some(app) = app_of(&c.host, &self.domain) else {
                let a = platform(404, "not_found");
                if edge.refuse_early(c.id, a.0, &a.1, &a.2) {
                    self.stats.no_app += 1;
                    self.stats.early += 1;
                }
                continue;
            };
            if self.stats.broken {
                continue;
            }
            let mut name = [0u8; EDGE_NAME];
            name[..app.len()].copy_from_slice(app.as_bytes());
            let mut h = MsgHdr::new(K_EDGE_CHECK, EDGE_NAME);
            h.inv = c.id;
            h.a = c.body_len as u64;
            match self.tx.put(&h, &[&name]) {
                Ok(true) => {
                    self.stats.checks += 1;
                    notify = true;
                }
                Ok(false) | Err(RingError::TooBig) => {}
                Err(RingError::PeerBroken) => self.stats.broken = true,
            }
        }
        notify
    }

    /// Bytes of large bodies in flight ([`BIG_MAX`]): the link's own, and the edge's (being read,
    /// being written).
    fn big(&self, edge: &Edge) -> usize {
        self.held() + edge.reading() + edge.out_backlog()
    }

    /// Bytes of large bodies the link holds: requests with a large body until their answer
    /// starts (being sent, then waiting), answers being gathered.
    fn held(&self) -> usize {
        self.rooms.values().sum::<usize>() + self.gather.values().map(|a| a.total()).sum::<usize>()
    }

    /// The next part of request `inv` into the ring, if it has room. `true`: it went.
    fn send_part(&mut self, inv: u64) -> bool {
        let Some(s) = self.sending.get_mut(&inv) else { return false };
        let n = (s.total() - s.at).min(PART_MAX);
        match self.tx.put(&spark_bmsg::part(inv, s.total(), s.at, n), &s.piece(s.at, n)) {
            Ok(true) => {
                s.at += n;
                s.go = false;
                if s.at >= s.total() {
                    self.sending.remove(&inv); // all of it is the manager's now
                }
                true
            }
            Ok(false) => {
                s.go = true;
                false
            }
            Err(RingError::TooBig) => {
                self.sending.remove(&inv);
                false
            }
            Err(RingError::PeerBroken) => {
                self.stats.broken = true;
                false
            }
        }
    }

    /// A word for the manager about an answer in parts: go on from `next`, or stop. Kept for the
    /// next round if the ring has no room. `true`: it went.
    fn word(&mut self, inv: u64, next: usize, stop: bool) -> bool {
        match self.tx.put(&spark_bmsg::more(inv, next, stop), &[]) {
            Ok(true) => true,
            Ok(false) => {
                self.words.push((inv, next, stop));
                false
            }
            Err(RingError::TooBig) => false,
            Err(RingError::PeerBroken) => {
                self.stats.broken = true;
                false
            }
        }
    }

    /// One part of an answer (`h`: its `K_PART`, `p`: its bytes). `true`: something was put in
    /// the ring to the manager.
    ///
    /// The first part holds the answer's own header and head whole (the manager sends it so): the
    /// head goes to the client at once with the body's first bytes, and every next part as it
    /// comes ([`Edge::respond_more`]) — the client does not wait for the whole answer, nor does
    /// the edge hold more of it than its client has not yet taken. The next part is asked for at
    /// once while [`Link::big_max`] is less than half taken (the cell is let go as soon as the ring
    /// allows); past half, at its client's pace ([`AHEAD`]); always within the room. A first part that makes no
    /// head the edge can send is gathered whole as before (its answer, likely 502, after the last).
    fn part_in(&mut self, edge: &mut Edge, h: &MsgHdr, p: Vec<u8>) -> bool {
        let inv = h.inv;
        if h.part_aborts() {
            self.gather.remove(&inv);
            if let Some(st) = self.streams.remove(&inv) {
                self.stats.cut += 1;
                edge.cut(st.conn);
            }
            return false;
        }
        if self.streams.contains_key(&inv) {
            return self.stream_in(edge, h, p);
        }
        if h.d == PART_OPEN {
            // a demo run's answer is never an open stream (see below): the run failed
            if let (Some(r), Some(d)) = (self.runs.remove(&inv), self.demo.as_mut()) {
                if let Some((conn, _)) = self.pending.remove(&inv) {
                    let (st, hd, body) = d.finish(&r, 502, &[], &[], edge.now_us());
                    edge.respond_owned(conn, st, &hd, body);
                }
                return self.word(inv, 0, true);
            }
            return self.open_start(edge, h, p);
        }
        let Some(&(conn, _)) = self.pending.get(&inv) else {
            // nobody waits for it (timed out, closed): the manager need not send the rest
            self.stats.stale += 1;
            self.gather.remove(&inv);
            return self.word(inv, 0, true);
        };
        if h.a == 0 {
            self.gather.remove(&inv);
            // the room its request held is the answer's to take
            self.rooms.remove(&inv);
            // a demo run's answer is the entry's to give (one in parts would go to the
            // visitor as the runner wrote it — any content type, any header, on the demo's own
            // origin): gathered whole within the runner's bound, then [`Demo::finish`]; past it
            // the run failed, the rest is not read
            let run_max = self.runs.contains_key(&inv).then(|| self.demo.as_ref().map(|d| d.lim.out_max)).flatten();
            if let Some(max) = run_max {
                if h.b as usize > max + EDGE_HEAD_MAX {
                    self.pending.remove(&inv);
                    if let (Some(r), Some(d)) = (self.runs.remove(&inv), self.demo.as_mut()) {
                        let (st, hd, body) = d.finish(&r, 502, &[], &[], edge.now_us());
                        edge.respond_owned(conn, st, &hd, body);
                    }
                    return self.word(inv, 0, true);
                }
            } else if let Some(head) = stream_head(h, &p) {
                return self.stream_start(edge, conn, h, p, head);
            }
            if self.big(edge) + h.b as usize > self.big_max {
                self.stats.big_full += 1;
                self.pending.remove(&inv);
                edge.respond_with(conn, 503, &platform(503, "unavailable").1, &platform(503, "unavailable").2);
                return self.word(inv, 0, true);
            }
            self.gather.insert(inv, Assembly::new(MSG_HDR + EDGE_DONE_BIG_MAX));
        }
        let pushed = match self.gather.get_mut(&inv) {
            Some(a) => a.push(h.b as usize, h.a as usize, &p),
            None => Push::Dropped,
        };
        match pushed {
            Push::More => {
                let got = self.gather.get(&inv).map_or(0, |a| a.got());
                self.word(inv, got, false)
            }
            Push::Whole(mut stream) => {
                self.gather.remove(&inv);
                self.pending.remove(&inv);
                self.stats.from_cells += 1;
                self.stats.parts_in += 1;
                let a = match spark_bmsg::whole(&stream) {
                    Some((inner, _)) if inner.valid_for_edge_whole() && inner.inv == inv => {
                        stream.drain(..MSG_HDR);
                        answer_owned(&inner, stream)
                    }
                    _ => {
                        self.stats.bad_msgs += 1;
                        platform(502, "bad_response")
                    }
                };
                let a = match (self.runs.remove(&inv), self.demo.as_mut()) {
                    (Some(r), Some(d)) => d.finish(&r, a.0, &a.1, &a.2, edge.now_us()),
                    _ => a,
                };
                if !edge.respond_owned(conn, a.0, &a.1, a.2) {
                    self.stats.stale += 1;
                }
                false
            }
            Push::Dropped | Push::Refused(_) => {
                // parts that make no answer: the request ends here, the manager is told to stop
                self.gather.remove(&inv);
                self.pending.remove(&inv);
                self.stats.bad_msgs += 1;
                let a = platform(502, "bad_response");
                edge.respond_with(conn, a.0, &a.1, &a.2);
                self.word(inv, 0, true)
            }
        }
    }

    /// The first part of an answer that can go to its client at once (`head`: [`stream_head`]).
    fn stream_start(&mut self, edge: &mut Edge, conn: ConnRef, h: &MsgHdr, mut p: Vec<u8>, head: (u16, Vec<(String, String)>, usize, usize)) -> bool {
        let inv = h.inv;
        let (status, headers, body_len, at) = head;
        p.drain(..at);
        // room for what it brings (the rest comes as there is room for it — never, in a room too
        // small for one more part: refused as before)
        if self.big(edge) + p.len() > self.big_max || PART_MAX + START_ROOM.min(self.big_max / 4) > self.big_max {
            self.stats.big_full += 1;
            self.pending.remove(&inv);
            let a = platform(503, "unavailable");
            edge.respond_with(conn, a.0, &a.1, &a.2);
            return self.word(inv, 0, true);
        }
        self.pending.remove(&inv);
        if !edge.respond_start(conn, status, &headers, body_len, p) {
            self.stats.stale += 1;
            return self.word(inv, 0, true);
        }
        let (total, next) = (h.b as usize, h.len as usize);
        if next >= total {
            // all of it in one part
            self.stats.from_cells += 1;
            self.stats.parts_in += 1;
            return false;
        }
        self.stats.streamed += 1;
        self.streams.insert(inv, Stream { conn, total, next, owed: true, open: false });
        self.ask(edge, inv)
    }

    /// The first part of an answer of unknown length (a stream, `spark_bmsg::PART_OPEN`): the
    /// answer's own header and head; its head goes to the client at once (chunked, no length),
    /// its body part by part as it comes, each asked for at the client's pace ([`OPEN_AHEAD`]).
    /// One that cannot begin (not the first part, a head the edge does not take, nobody waits for
    /// it) ends here and the manager is told to stop.
    fn open_start(&mut self, edge: &mut Edge, h: &MsgHdr, mut p: Vec<u8>) -> bool {
        let inv = h.inv;
        let Some(&(conn, _)) = self.pending.get(&inv) else {
            self.stats.stale += 1;
            return self.word(inv, 0, true);
        };
        self.rooms.remove(&inv);
        self.gather.remove(&inv);
        let head = (h.a == 0).then(|| open_head(h, &p)).flatten();
        let Some((status, headers, at)) = head else {
            self.pending.remove(&inv);
            self.stats.bad_msgs += 1;
            let a = platform(502, "bad_response");
            edge.respond_with(conn, a.0, &a.1, &a.2);
            return self.word(inv, 0, true);
        };
        self.pending.remove(&inv);
        p.drain(..at);
        match edge.respond_open(conn, status, &headers, p) {
            None => {
                self.stats.stale += 1;
                return self.word(inv, 0, true);
            }
            Some(false) => {
                // no body on the wire (HEAD, 204, 304): it is all here, the stream is not wanted
                self.stats.from_cells += 1;
                return self.word(inv, 0, true);
            }
            Some(true) => {}
        }
        self.stats.open += 1;
        if h.e != spark_bmsg::OPEN_MORE {
            // all of it in its first part
            edge.respond_end(conn, h.e == spark_bmsg::OPEN_END);
            self.stats.from_cells += 1;
            return false;
        }
        let mut st = Stream { conn, total: 0, next: 0, owed: true, open: true };
        st.set_open(OpenIn::new(h.len as usize));
        self.streams.insert(inv, st);
        self.ask(edge, inv)
    }

    /// The next part of an answer of unknown length: written as it is (chunked), the next asked
    /// for at the client's pace; the last ends the answer (with its last chunk, or — the source
    /// broke off — with the connection's end). Not the part asked for: the client is cut off.
    fn open_in(&mut self, edge: &mut Edge, h: &MsgHdr, p: Vec<u8>) -> bool {
        let inv = h.inv;
        let Some(st) = self.streams.get_mut(&inv) else { return false };
        let conn = st.conn;
        let got = if st.open {
            let mut o = st.open_in();
            let got = o.take(h);
            st.set_open(o);
            got
        } else {
            OpenPart::Bad
        };
        if got == OpenPart::Bad {
            self.streams.remove(&inv);
            self.stats.bad_msgs += 1;
            self.stats.cut += 1;
            edge.cut(conn);
            return self.word(inv, 0, true);
        }
        if !p.is_empty() && !edge.respond_more(conn, p) {
            // its client went in the meantime
            self.streams.remove(&inv);
            self.stats.gone += 1;
            return self.word(inv, 0, true);
        }
        if let Some(b) = edge.answer_backlog(conn) {
            self.stats.open_peak = self.stats.open_peak.max(b);
        }
        if let OpenPart::End(whole) = got {
            self.streams.remove(&inv);
            self.stats.from_cells += 1;
            self.stats.parts_in += 1;
            edge.respond_end(conn, whole);
            return false;
        }
        self.ask(edge, inv)
    }

    /// The next part of an answer being written as it comes.
    fn stream_in(&mut self, edge: &mut Edge, h: &MsgHdr, p: Vec<u8>) -> bool {
        let inv = h.inv;
        let Some(st) = self.streams.get(&inv) else { return false };
        if st.open || h.d == PART_OPEN {
            return self.open_in(edge, h, p);
        }
        let (conn, next) = (st.conn, st.next + p.len());
        if h.a as usize != st.next || h.b as usize != st.total || p.is_empty() || next > st.total {
            // not the part asked for: the answer cannot be finished — its client is cut off (the
            // head is out), the manager told to stop
            self.streams.remove(&inv);
            self.stats.bad_msgs += 1;
            self.stats.cut += 1;
            edge.cut(conn);
            return self.word(inv, 0, true);
        }
        if !edge.respond_more(conn, p) {
            // its client went in the meantime
            self.streams.remove(&inv);
            self.stats.gone += 1;
            return self.word(inv, 0, true);
        }
        if next == st.total {
            self.streams.remove(&inv);
            self.stats.from_cells += 1;
            self.stats.parts_in += 1;
            return false;
        }
        if let Some(st) = self.streams.get_mut(&inv) {
            (st.next, st.owed) = (next, true);
        }
        self.ask(edge, inv)
    }

    /// The `K_MORE` an answer being written owes the manager, if [`Link::big_max`] has room for
    /// the part it brings — less [`START_ROOM`], kept for the first parts of answers yet to begin
    /// (so many answers at once all begin, instead of the late ones getting 503 while the early
    /// ones fill the room). `true`: it went.
    fn ask(&mut self, edge: &Edge, inv: u64) -> bool {
        let Some(st) = self.streams.get(&inv) else { return false };
        if !st.owed {
            return false;
        }
        let big = self.big(edge);
        if st.open {
            // a stream: always at its client's pace, and within the room
            let backlog = edge.answer_backlog(st.conn);
            if let Some(b) = backlog {
                self.stats.open_peak = self.stats.open_peak.max(b);
            }
            if !(backlog.is_some_and(|b| b < OPEN_AHEAD) && big + OPEN_PART_MAX <= self.big_max) {
                return false;
            }
            let Some(st) = self.streams.get_mut(&inv) else { return false };
            let mut o = st.open_in();
            let w = o.ask(inv);
            st.set_open(o);
            return self.word(inv, w.a as usize, false);
        }
        let room = big + PART_MAX + START_ROOM.min(self.big_max / 4) <= self.big_max;
        // past half the room: at the client's pace
        let paced = big <= self.big_max / 2 || edge.answer_backlog(st.conn).is_some_and(|b| b < AHEAD);
        if !(room && paced) {
            return false;
        }
        let Some(st) = self.streams.get_mut(&inv) else { return false };
        st.owed = false;
        let next = st.next;
        self.word(inv, next, false)
    }

    /// The manager's answers: each to its connection, if that is still waiting. Forgets requests
    /// older than `keep_ms`. `true`: notify the manager (it waits for room in its ring, or
    /// something was put in the ring to it: the next part of a request, a word about an answer).
    pub fn receive(&mut self, edge: &mut Edge) -> bool {
        let notify = self.receive_inner(edge);
        let pending = &self.pending;
        self.rooms.retain(|inv, _| pending.contains_key(inv));
        edge.held = self.held();
        notify
    }

    fn receive_inner(&mut self, edge: &mut Edge) -> bool {
        let now = edge.now_ms();
        let keep = self.keep_ms;
        self.pending.retain(|_, (_, t)| now.saturating_sub(*t) <= keep);
        if !self.runs.is_empty() {
            // a run is the entry's until its answer went (in parts too: gathered, never streamed)
            let pending = &self.pending;
            self.runs.retain(|inv, _| pending.contains_key(inv));
        }
        // an answer being written whose client went (or was dropped): the manager stops
        let gone: Vec<u64> = self.streams.iter().filter(|(_, st)| edge.answer_backlog(st.conn).is_none()).map(|(inv, _)| *inv).collect();
        for inv in gone {
            self.streams.remove(&inv);
            self.stats.gone += 1;
            self.words.push((inv, 0, true));
        }
        if self.sending.len() + self.gather.len() > 0 {
            // a transfer nobody waits for any more: given up now, not when its time is out — the
            // manager stops (and ends the cell's request), the room is the next upload's
            let pending = &self.pending;
            let gone = |inv: &u64| pending.get(inv).is_none_or(|(c, _)| !edge.waiting_on(*c));
            let gone: Vec<(u64, bool)> = self.sending.keys().filter(|i| gone(i)).map(|i| (*i, true)).chain(self.gather.keys().filter(|i| gone(i)).map(|i| (*i, false))).collect();
            for (inv, out) in gone {
                self.stats.gone += 1;
                self.pending.remove(&inv);
                if out {
                    self.sending.remove(&inv);
                    self.aborts.push(inv);
                } else {
                    self.gather.remove(&inv);
                    self.words.push((inv, 0, true));
                }
            }
        }
        let mut notify = false;
        if self.stats.broken {
            return false;
        }
        for inv in core::mem::take(&mut self.aborts) {
            match self.tx.put(&spark_bmsg::part_abort(inv), &[]) {
                Ok(true) => notify = true,
                Ok(false) => self.aborts.push(inv),
                Err(RingError::TooBig) => {}
                Err(RingError::PeerBroken) => {
                    self.stats.broken = true;
                    return false;
                }
            }
        }
        // what found no room in the ring last round
        for (inv, next, stop) in core::mem::take(&mut self.words) {
            notify |= self.word(inv, next, stop);
        }
        let waiting: Vec<u64> = self.sending.iter().filter(|(_, s)| s.go).map(|(inv, _)| *inv).collect();
        for inv in waiting {
            notify |= self.send_part(inv);
        }
        // answers being written that wait for room for their next part, in the order they began
        let owed: Vec<u64> = self.streams.iter().filter(|(_, st)| st.owed).map(|(inv, _)| *inv).collect();
        for inv in owed {
            notify |= self.ask(edge, inv);
        }
        for _ in 0..DONE_PER_ROUND {
            let h = match self.rx.peek() {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(_) => {
                    self.stats.broken = true;
                    break;
                }
            };
            if h.valid_for_edge() && h.kind == K_EDGE_CERT {
                let mut p = vec![0u8; h.len as usize];
                if self.rx.payload(&h, 0, &mut p) && self.certs.len() < 4 {
                    self.stats.certs += 1;
                    self.certs.push((h.inv, p));
                } else {
                    self.stats.bad_msgs += 1;
                }
            } else if h.valid_for_edge() && h.kind == K_EDGE_CHECKED && h.a == EDGE_PASS {
                // nothing refuses it by its head: its body comes in at full speed
                if edge.pass_check(h.inv) {
                    self.stats.passed += 1;
                }
            } else if h.valid_for_edge() && h.kind == K_EDGE_CHECKED {
                // a request refused by its head while its body is still being read: the answer
                // it would get after the upload, now (a late one — the body was read whole and the
                // request went on — is dropped: that request gets the same answer itself)
                let mut d = MsgHdr::new(K_EDGE_DONE, 0);
                d.inv = h.inv;
                d.a = h.a;
                let (st, hd, body) = answer(&d, &[]);
                if edge.refuse_early(h.inv, st, &hd, &body) {
                    self.stats.early += 1;
                }
            } else if h.valid_for_edge() && h.kind == K_MORE {
                // the manager's word about a request in parts: the next part (it has taken
                // everything up to `a`), or stop — its answer follows as for any request
                match self.sending.get(&h.inv).map(|s| s.at) {
                    Some(_) if h.b == 1 => {
                        self.sending.remove(&h.inv);
                    }
                    Some(at) if at as u64 == h.a => {
                        if self.send_part(h.inv) {
                            notify = true;
                        }
                    }
                    _ => self.stats.stale += 1,
                }
            } else if h.valid_for_edge() && h.kind == K_PART {
                let mut p = vec![0u8; h.len as usize];
                if self.rx.payload(&h, 0, &mut p) {
                    notify |= self.part_in(edge, &h, p);
                } else {
                    self.stats.bad_msgs += 1;
                }
            } else if h.valid_for_edge() {
                let mut p = vec![0u8; h.len as usize];
                if self.rx.payload(&h, 0, &mut p) {
                    self.stats.from_cells += 1;
                    // the request is over, whatever of it was still on its way in parts; an answer
                    // already being written cannot take this one: its client is cut off
                    self.sending.remove(&h.inv);
                    self.gather.remove(&h.inv);
                    if let Some(st) = self.streams.remove(&h.inv) {
                        self.stats.cut += 1;
                        edge.cut(st.conn);
                    }
                    match self.pending.remove(&h.inv) {
                        Some((c, _)) => {
                            // the room its request held is the answer's to take
                            self.rooms.remove(&h.inv);
                            let (st, hd, body) = answer_owned(&h, p);
                            let (st, hd, body) = match (self.runs.remove(&h.inv), self.demo.as_mut()) {
                                (Some(r), Some(d)) => d.finish(&r, st, &hd, &body, edge.now_us()),
                                _ => (st, hd, body),
                            };
                            let n = body.len();
                            // a large answer whole in one message takes room as any other: none
                            // left — 503, as for one in parts
                            if n > crate::edge::BODY_FREE && self.big(edge) + n > self.big_max {
                                self.stats.big_full += 1;
                                let a = platform(503, "unavailable");
                                edge.respond_with(c, a.0, &a.1, &a.2);
                            } else if !edge.respond_owned(c, st, &hd, body) {
                                self.stats.stale += 1;
                            }
                        }
                        None => self.stats.stale += 1,
                    }
                } else {
                    self.stats.bad_msgs += 1;
                }
            } else {
                self.stats.bad_msgs += 1;
            }
            notify |= self.rx.consume(&h);
        }
        notify
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::http::Head;
    use alloc::string::ToString;
    use spark_proto::Outcome;

    fn req(host: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
        Request {
            conn: ConnRef { slot: 0, epoch: 1 },
            head: Head {
                method: "POST".into(),
                path: path.into(),
                host: host.into(),
                keep_alive: true,
                headers: headers.iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect(),
                head_len: 0,
                body_len: body.len(),
                chunked: false,
                expect_continue: false,
                http10: false,
            },
            body: body.to_vec(),
            peer: ([1, 2, 3, 4], 5),
            at_us: 0,
        }
    }

    #[test]
    fn apps_are_found_by_host() {
        let d = "spark.test";
        for (h, a) in [
            ("shop.spark.test", Some("shop")),
            ("shop.spark.test:443", Some("shop")),
            ("shop.spark.test.", Some("shop")),
            ("shop.SPARK.Test", Some("shop")),
            ("a-1.spark.test", Some("a-1")),
            ("api.spark.test", None),
            ("spark.test", None),
            (".spark.test", None),
            ("a.b.spark.test", None),
            ("shopspark.test", None),
            ("shop.spark.test.evil", None),
            ("shop.other.test", None),
            ("Shop.spark.test", None), // Head::host is lowercase; anything else is not a name
            ("sh_op.spark.test", None),
            ("shop.spark.test:x", None),
            ("é.spark.test", None),
            ("", None),
        ] {
            assert_eq!(app_of(h, d), a, "{h}");
        }
        assert_eq!(app_of("shop.spark.test", "spark.test."), Some("shop"));
        assert_eq!(app_of("shop.spark.test", ""), None);
        let long = alloc::format!("{}.spark.test", "a".repeat(63));
        assert_eq!(app_of(&long, d).map(str::len), Some(63));
        let long = alloc::format!("{}.spark.test", "a".repeat(64));
        assert_eq!(app_of(&long, d), None);
    }

    #[test]
    fn the_invoke_carries_both_heads_as_the_gateway_builds_them() {
        let hdrs = [("host", "shop.spark.test"), ("content-length", "3"), ("x-q", "a\"b\\c\té"), ("connection", "keep-alive"), ("x-uno-spark-timer", "forged"), ("x-uno-spark-attempt", "1")];
        let r = req("shop.spark.test", "/p?q=1", &hdrs, b"abc");
        let (h, head) = invoke_msg(9, "shop", &r).unwrap();
        assert_eq!((h.kind, h.inv), (K_EDGE_INVOKE, 9));
        assert_eq!(h.len as usize, head.len() + 3);
        assert!(h.valid_from_edge());
        assert_eq!(&head[..4], b"shop");
        assert!(head[4..EDGE_NAME].iter().all(|&b| b == 0));
        let json = &head[EDGE_NAME..EDGE_NAME + h.a as usize];
        let pc = &head[EDGE_NAME + h.a as usize..];
        assert_eq!(pc.len() as u64, h.b);
        let kept: Vec<(String, String)> = [("host", "shop.spark.test"), ("x-q", "a\"b\\c\té")].iter().map(|(k, v)| (String::from(*k), String::from(*v))).collect();
        // byte for byte what spark-gw sends a core module
        let want = serde_json::json!({"method": "POST", "url": "https://shop.spark.test/p?q=1", "headers": kept}).to_string();
        assert_eq!(core::str::from_utf8(json).unwrap(), want);
        assert_eq!(want, r#"{"headers":[["host","shop.spark.test"],["x-q","a\"b\\c\té"]],"method":"POST","url":"https://shop.spark.test/p?q=1"}"#);
        let rh: ReqHead = spark_proto::head_from_bytes(pc).unwrap();
        assert_eq!(rh, ReqHead { method: "POST".into(), url: "https://shop.spark.test/p?q=1".into(), headers: kept });
    }

    #[test]
    fn too_large_requests_are_refused_before_sending() {
        // exactly what fits one ring message
        let big = vec![0u8; EDGE_IN_MAX];
        let r0 = req("a.spark.test", "/", &[], b"");
        let (h0, _) = invoke_msg(1, "a", &r0).unwrap();
        let r = req("a.spark.test", "/", &[], &big[..EDGE_IN_MAX - h0.len as usize]);
        let (h, _) = invoke_msg(1, "a", &r).unwrap();
        assert_eq!(h.len as usize, EDGE_IN_MAX);
        assert!(h.valid_from_edge());
        // one byte more, and the edge's own 1 MiB body: a message for parts, not for the ring
        for n in [EDGE_IN_MAX - h0.len as usize + 1, http::BODY_MAX] {
            let (h, head) = invoke_msg(1, "a", &req("a.spark.test", "/", &[], &vec![0u8; n])).unwrap();
            assert!(!h.valid_from_edge() && h.valid_from_edge_whole(), "{n}");
            assert!(MSG_HDR + head.len() <= PART_MAX, "the first part holds the heads whole");
        }
        // past what a cell takes in parts
        let r = req("a.spark.test", "/", &[], &vec![0u8; EDGE_IN_BIG_MAX]);
        assert_eq!(invoke_msg(1, "a", &r).unwrap_err().0, 413);
        // a transfer cut anywhere is the same bytes
        let s = Sending { inner: [1; MSG_HDR], head: vec![2; 100], body: vec![3; 1000], at: 0, go: false };
        let all: Vec<u8> = [&[1u8; MSG_HDR][..], &[2; 100], &[3; 1000]].concat();
        for n in [1usize, 63, 64, 65, 163, 164, 165, 500, 5000] {
            let mut got = Vec::new();
            for off in (0..s.total()).step_by(n) {
                let p = s.piece(off, n.min(s.total() - off));
                got.extend(p.iter().flat_map(|x| x.iter().copied()));
            }
            assert_eq!(got, all, "pieces of {n}");
        }
        // heads: a value of control characters escapes to six times its size
        let v = "\u{1}".repeat(EDGE_HEAD_MAX / 6 + 10);
        let r = req("a.spark.test", "/", &[("x", &v)], b"");
        assert_eq!(invoke_msg(1, "a", &r).unwrap_err().0, 431);
        let many: Vec<(&str, &str)> = (0..=spark_proto::MAX_PAIRS).map(|_| ("x", "y")).collect();
        assert_eq!(invoke_msg(1, "a", &req("a.spark.test", "/", &many, b"")).unwrap_err().0, 431);
        let long = "a".repeat(64);
        for bad in ["", "a\0b", long.as_str()] {
            assert_eq!(invoke_msg(1, bad, &r0).unwrap_err().0, 404, "{bad:?}");
        }
    }

    fn done(a: u64, component: bool, head: &[u8], body: &[u8]) -> (MsgHdr, Vec<u8>) {
        let mut p = head.to_vec();
        p.extend_from_slice(body);
        let mut h = MsgHdr::new(K_EDGE_DONE, p.len());
        h.inv = 1;
        h.a = a;
        h.b = component as u64;
        h.c = head.len() as u64;
        (h, p)
    }

    fn status(a: &Answer) -> u16 {
        a.0
    }

    #[test]
    fn outcome_indices_are_postcard_s() {
        for (o, i) in [(Outcome::Ok, OK), (Outcome::CpuLimit, CPU_LIMIT), (Outcome::WallLimit, WALL_LIMIT), (Outcome::Oom, OOM), (Outcome::Unavailable, UNAVAILABLE), (Outcome::Trap, 1), (Outcome::NoResponse, 5), (Outcome::Cancelled, 6)] {
            assert_eq!(postcard::to_allocvec(&o).unwrap(), [i as u8], "{o:?}");
        }
    }

    #[test]
    fn answers_mirror_the_gateway() {
        let (h, p) = done(0, false, br#"{"status":201,"headers":[["x-a","1"],["content-type","text/plain"]]}"#, b"hi");
        let a = answer(&h, &p);
        assert_eq!(a, (201, vec![("x-a".into(), "1".into()), ("content-type".into(), "text/plain".into())], b"hi".to_vec()));
        let rh = spark_proto::head_to_bytes(&RespHead { status: 418, headers: vec![("x-c".into(), "2".into())] });
        let (h, p) = done(0, true, &rh, b"tea");
        assert_eq!(answer(&h, &p), (418, vec![("x-c".into(), "2".into())], b"tea".to_vec()));
        // status outside 100..=599, odd headers: as the gateway
        for (head, st, n) in [(&br#"{"status":700}"#[..], 200, 0), (br#"{"status":"404"}"#, 200, 0), (br#"{"headers":[["a",1]]}"#, 200, 0), (br#"[1,2]"#, 200, 0), (br#"{"status":204,"headers":{"a":"b"}}"#, 204, 0)] {
            let (h, p) = done(0, false, head, b"");
            let a = answer(&h, &p);
            assert_eq!((a.0, a.1.len()), (st, n), "{:?}", core::str::from_utf8(head));
        }
        let rh = spark_proto::head_to_bytes(&RespHead { status: 9, headers: vec![] });
        let (h, p) = done(0, true, &rh, b"");
        assert_eq!(status(&answer(&h, &p)), 200);
        // 1xx cannot be a final answer
        let (h, p) = done(0, false, br#"{"status":101}"#, b"");
        assert_eq!(status(&answer(&h, &p)), 502);
        for (a, st, code) in [(2, 503, "cpu_limit"), (3, 504, "wall_limit"), (4, 500, "oom"), (7, 503, "unavailable"), (1, 500, "crashed"), (5, 500, "crashed"), (6, 500, "crashed"), (99, 500, "crashed"), (EDGE_NO_APP, 404, "not_found"), (EDGE_BAD, 400, "bad_request"), (EDGE_OFF, 403, "disabled"), (EDGE_QUOTA, 429, "limit_exhausted"), (EDGE_RATE, 429, "rate_limited")] {
            let (h, p) = done(a, false, b"", b"");
            let x = answer(&h, &p);
            assert_eq!(x.0, st);
            assert_eq!(x.1[0], ("X-Uno-Spark-Error".into(), code.into()));
            assert_eq!(x.2, alloc::format!("{{\"error\":\"{code}\"}}").into_bytes());
        }
        let (h, p) = done(0, false, b"", b"");
        assert_eq!(status(&answer(&h, &p)), 500, "Ok without an answer");

        // the account's rate: Retry-After is the manager's seconds (DONE `b`), kept to 1..=60
        for (b, want) in [(0, "1"), (1, "1"), (7, "7"), (3600, "60")] {
            let mut h = MsgHdr::new(K_EDGE_DONE, 0);
            (h.inv, h.a, h.b) = (1, EDGE_RATE, b);
            let x = answer(&h, &[]);
            assert_eq!(x.1.iter().find(|(k, _)| k == "Retry-After").map(|(_, v)| v.as_str()), Some(want));
        }
        // an app the gateway is bringing back: 503 with the manager's Retry-After, not 404
        let mut h = MsgHdr::new(K_EDGE_DONE, 0);
        (h.inv, h.a, h.b) = (1, EDGE_COMING, 5);
        let x = answer(&h, &[]);
        assert_eq!((x.0, x.1[0].1.as_str()), (503, "unavailable"));
        assert_eq!(x.1.iter().find(|(k, _)| k == "Retry-After").map(|(_, v)| v.as_str()), Some("5"));
    }

    #[test]
    fn hostile_answers_get_502() {
        // bad UTF-8 and broken JSON in a module head, garbage for a component head
        for (head, comp) in [(&b"{\"status\":200,\"headers\":[[\"a\",\"\xff\"]]}"[..], false), (b"{\"status\":", false), (b"\xff\xfe", false), (b"", false), (b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", true), (b"", true)] {
            let (h, p) = done(0, comp, head, b"body");
            let a = answer(&h, &p);
            assert_eq!(a.0, 502, "{head:?}");
            assert_eq!(a.2, br#"{"error":"bad_response"}"#);
        }
        // a component head claiming more pairs than allowed, or huge counts
        let mut rh = vec![0xc8, 0x01]; // status 200 as a varint
        rh.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]); // headers: 2^32-1 of them
        let (h, p) = done(0, true, &rh, b"");
        assert_eq!(status(&answer(&h, &p)), 502);
        let many = RespHead { status: 200, headers: vec![(String::new(), String::new()); spark_proto::MAX_PAIRS + 1] };
        let (h, p) = done(0, true, &spark_proto::head_to_bytes(&many), b"");
        assert_eq!(status(&answer(&h, &p)), 502);
        // lengths that do not add up, a wrong kind, an unknown head kind
        let (mut h, p) = done(0, false, br#"{"status":200}"#, b"x");
        h.c = p.len() as u64 + 1;
        assert_eq!(status(&answer(&h, &p)), 502);
        h.c = u64::MAX;
        assert_eq!(status(&answer(&h, &p)), 502);
        let (mut h, p) = done(0, false, br#"{"status":200}"#, b"x");
        h.len += 1;
        assert_eq!(status(&answer(&h, &p)), 502);
        let (mut h, p) = done(0, false, br#"{"status":200}"#, b"x");
        h.kind = K_EDGE_INVOKE;
        assert_eq!(status(&answer(&h, &p)), 502);
        let (mut h, p) = done(0, false, br#"{"status":200}"#, b"x");
        h.b = 2;
        assert_eq!(status(&answer(&h, &p)), 502);
        // a deep JSON head does not overflow the stack (serde_json's recursion limit)
        let mut deep = vec![b'['; 100_000];
        deep.extend(vec![b']'; 100_000]);
        let (h, p) = done(0, false, &deep, b"");
        assert_eq!(status(&answer(&h, &p)), 502);
    }
}
