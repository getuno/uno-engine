// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The guardian's end of the data link over rings in memory, with a broker played by hand.

use super::*;
use spark_bmsg::{RING_HDR, Reader, Writer};
use uno_guardian_core::{Config, MemStore, NoSink};

const CAP: usize = 2 << 20;

struct Fixed;
impl Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_792_000_000_000
    }
}

type Loop = DataLoop<MemStore<NoSink>, NoRunner, NoRunner, Fixed, VouchPolicy>;

/// The tests' vouch key (the PD's is random at every start).
const KEY: [u8; 32] = [0x5a; 32];

fn vp() -> VouchPolicy {
    VouchPolicy::new(KEY)
}

/// A vouch ticket of the tests' key, valid long after any clock of the tests.
fn vt(account: u64, app: &str, space: &str, operation: &str) -> String {
    vp().ticket(account, app, space, operation, u64::MAX / 2)
}

/// A ring region on the heap, 8-byte aligned.
struct Region(Vec<u64>);
impl Region {
    fn new() -> Region {
        Region(vec![0u64; (RING_HDR + CAP) / 8])
    }
    fn base(&mut self) -> *mut u8 {
        self.0.as_mut_ptr() as *mut u8
    }
}

/// The broker's side: it writes `to_guardian`, reads `from_guardian`, and writes its ring
/// generation into the aux word at every start as the real one does.
struct Broker {
    to_g: Region,
    from_g: Region,
    w: Writer,
    r: Reader,
    starts: u64,
}

impl Broker {
    fn new() -> (Broker, Loop) {
        let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, vp(), Config::default());
        Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) })
    }
    /// The rings and a loop over them built by `mk(to_guardian, from_guardian)`.
    fn with<L>(mk: impl FnOnce(*mut u8, *mut u8) -> L) -> (Broker, L) {
        let mut to_g = Region::new();
        let mut from_g = Region::new();
        let (w, r) = unsafe { (Writer::new(to_g.base(), CAP), Reader::new(from_g.base(), CAP)) };
        let l = mk(to_g.base(), from_g.base());
        let mut b = Broker { to_g, from_g, w, r, starts: 0 };
        b.start();
        (b, l)
    }
    /// A life of the broker, as `data_core` in the broker's net.rs: its own ring reset, the
    /// guardian's ring joined at the tail, the generation written.
    fn start(&mut self) {
        self.w.reset();
        self.r = unsafe { Reader::new_at_tail(self.from_g.base(), CAP) };
        self.starts += 1;
        unsafe { core::ptr::write_volatile(self.to_g.base().add(spark_bmsg::OFF_AUX) as *mut u64, self.starts << 16) };
    }
    fn send(&mut self, mut h: MsgHdr, p: &[u8]) {
        h.len = p.len() as u32;
        assert_eq!(self.w.put(&h, &[p]), Ok(true));
    }
    fn session(&mut self, n: u64) {
        let mut h = MsgHdr::new(K_SESSION, 0);
        h.a = n;
        self.send(h, &[]);
    }
    fn req(&mut self, id: u64, head: Value, body: &[u8]) {
        let bytes = spark_proto::encode(id, &Frame::GuardianReq { head: head.to_string().into_bytes(), body: body.to_vec() });
        let mut h = MsgHdr::new(K_GUARDIAN_REQ, bytes.len());
        h.inv = id;
        self.send(h, &bytes);
    }
    /// Any frame of the gateway, as the broker's data core passes it on (`Role::Data`).
    fn frame(&mut self, id: u64, f: Frame) {
        match spark_bmsg::frame_to_msgs_on(spark_bmsg::Role::Data, id, f) {
            spark_bmsg::Xlate::Msgs(m) => {
                for (h, p) in m {
                    self.send(h, &p);
                }
            }
            spark_bmsg::Xlate::Reply(r) => panic!("the broker answered by itself: {r:?}"),
            spark_bmsg::Xlate::Ignore => panic!("the broker dropped it"),
        }
    }
    /// A request as a gateway with `caps=parts` sends it: whole if it fits one message, else in
    /// `GuardianPart`s of `DATA_PART_MAX` bytes of its body.
    fn parts(&mut self, id: u64, head: Value, body: &[u8]) -> usize {
        let head = head.to_string().into_bytes();
        let whole = Frame::GuardianReq { head: head.clone(), body: body.to_vec() };
        if spark_proto::encode(id, &whole).len() <= DATA_MSG_MAX {
            self.frame(id, whole);
            return 1;
        }
        let mut n = 0;
        for (at, k) in spark_proto::cont::pieces(body.len(), spark_proto::DATA_PART_MAX) {
            self.frame(id, Frame::GuardianPart { head: if at == 0 { head.clone() } else { Vec::new() }, total: body.len() as u64, offset: at as u64, data: body[at..at + k].to_vec() });
            n += 1;
        }
        n
    }
    fn repl(&mut self, conn: u32, data: &[u8]) {
        let bytes = spark_proto::encode(0, &Frame::Repl { conn, data: data.to_vec() });
        self.send(MsgHdr::new(K_REPL, bytes.len()), &bytes);
    }
    /// Everything the guardian wrote: `(kind, a, frame)`.
    fn take(&mut self) -> Vec<(u32, u64, Option<(u64, Frame)>)> {
        let mut out = Vec::new();
        while let Ok(Some(h)) = self.r.peek() {
            let mut p = vec![0u8; h.len as usize];
            assert!(self.r.payload(&h, 0, &mut p));
            let f = (h.kind == K_FRAME).then(|| spark_proto::decode(&p).map(|(id, f, _)| (id, f)).expect("a frame the guardian encoded"));
            out.push((h.kind, h.a, f));
            self.r.consume(&h);
        }
        out
    }
}

fn head(method: &str, path: &str, headers: &[(&str, &str)]) -> Value {
    json!({ "method": method, "path": path, "query": "", "headers": headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>() })
}

/// The answers in what the guardian wrote, gathered as the gateway does: `(id, status, body,
/// how many frames it came in)`.
fn answers(out: &[(u32, u64, Option<(u64, Frame)>)]) -> Vec<(u64, u16, Vec<u8>, usize)> {
    let status = |h: &[u8]| serde_json::from_slice::<Value>(h).unwrap()["status"].as_u64().unwrap() as u16;
    let mut done = Vec::new();
    let mut open: Option<(u64, u16, Vec<u8>, usize, u64)> = None;
    for (_, _, f) in out {
        match f {
            Some((id, Frame::GuardianResp { head, body })) => done.push((*id, status(head), body.clone(), 1)),
            Some((id, Frame::GuardianPart { head, total, offset, data })) => {
                if *offset == 0 {
                    assert!(open.is_none(), "a new answer in parts before the last one was whole");
                    open = Some((*id, status(head), Vec::new(), 0, *total));
                }
                let o = open.as_mut().expect("a part of no answer");
                assert_eq!((o.0, o.2.len() as u64, o.4), (*id, *offset, *total), "parts in order, each once");
                assert!(*offset == 0 || head.is_empty() && data.len() <= spark_proto::DATA_PART_MAX);
                o.2.extend_from_slice(data);
                o.3 += 1;
                if o.2.len() as u64 == *total {
                    let (id, st, body, n, _) = open.take().unwrap();
                    done.push((id, st, body, n));
                }
            }
            _ => {}
        }
    }
    assert!(open.is_none(), "an answer in parts left unfinished");
    done
}

fn status_of(f: &Frame) -> (u16, Value) {
    match f {
        Frame::GuardianResp { head, body } => {
            let h: Value = serde_json::from_slice(head).unwrap();
            (h["status"].as_u64().unwrap() as u16, serde_json::from_slice(body).unwrap_or(Value::Null))
        }
        other => panic!("not a GuardianResp: {other:?}"),
    }
}

fn vouched(account: u64, app: &str, ceiling: &str) -> Vec<(String, String)> {
    vec![("x-uno-account".into(), account.to_string()), ("x-uno-app".into(), app.into()), ("x-uno-invocation".into(), "inv-1".into()), ("x-uno-ceiling".into(), ceiling.into())]
}

fn hv(h: &[(String, String)]) -> Vec<(&str, &str)> {
    h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

/// A space the tests write to: created through the data link with a vouch for `admin`, owned by
/// account 7 (the account of the tests' vouched calls).
fn put_space(b: &mut Broker, l: &mut Loop, space: &str, policy: &str) {
    let auth = format!("Bearer {}", vt(1, "ops", space, "admin"));
    let body = json!({ "policy": policy, "tables": { "accounts": { "columns": { "balance": "int" }, "invariants": ["balance >= 0"] } }, "owner": 7 });
    b.req(7, head("PUT", &format!("/v1/spaces/{space}"), &[("authorization", &auth), ("content-type", "application/json")]), body.to_string().as_bytes());
    assert!(l.poll());
    let got = b.take();
    let (st, body) = status_of(got[0].2.as_ref().unwrap().1.borrow());
    assert!(st == 201 || st == 200, "PUT {space}: {st} {body}");
}

use core::borrow::Borrow;

#[test]
fn a_session_is_acked_and_the_guardian_says_hello_first() {
    let (mut b, mut l) = Broker::new();
    assert!(!l.poll(), "nothing to say before a session");
    b.session(1);
    assert!(l.poll());
    let got = b.take();
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].0, got[0].1), (K_SESSION_ACK, 1));
    match &got[1].2 {
        Some((0, Frame::Hello { system, max_cells: 0 })) => {
            let s = core::str::from_utf8(system).unwrap();
            assert!(s.contains(spark_proto::CAP_GUARDIAN) && !s.contains(spark_proto::CAP_REPL), "{s}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(l.session(), Some(1));
    assert_eq!(l.stats.sessions, 1);
}

#[test]
fn a_vouched_space_call_is_answered_under_the_ceiling() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    put_space(&mut b, &mut l, "bank:main", "");

    // head: read within the ceiling
    let h = vouched(7, "wallet", "read:bank:main, op:bank/insert");
    b.req(11, head("GET", "/internal/space/bank:main/head", &hv(&h)), b"");
    // outside the ceiling: the needed grant is named
    let narrow = vouched(7, "wallet", "read:shop:main");
    b.req(12, head("GET", "/internal/space/bank:main/head", &hv(&narrow)), b"");
    // a user's ticket cannot be verified here: refused, not downgraded
    let mut with_ticket = h.clone();
    with_ticket.push(("x-uno-ticket".into(), "EqAB.biscuit".into()));
    b.req(13, head("GET", "/internal/space/bank:main/head", &hv(&with_ticket)), b"");
    // an op within the ceiling: every row decision fails closed without the policy module
    b.req(14, head("POST", "/internal/space/bank:main/op", &hv(&h)), br#"{"id":"r-14","op":"insert","args":{"table":"accounts","id":"alice","row":{"balance":10}}}"#);
    // the same op outside the ceiling
    b.req(15, head("POST", "/internal/space/bank:main/op", &hv(&h)), br#"{"id":"r-15","op":"delete","args":{"table":"accounts","id":"alice"}}"#);
    // no vouching headers at all
    b.req(16, head("GET", "/internal/space/bank:main/head", &[]), b"");
    // not a space call
    b.req(17, head("GET", "/internal/nope", &[]), b"");
    // head not JSON
    let bytes = spark_proto::encode(18, &Frame::GuardianReq { head: b"nope".to_vec(), body: Vec::new() });
    let mut mh = MsgHdr::new(K_GUARDIAN_REQ, bytes.len());
    mh.inv = 18;
    b.send(mh, &bytes);
    assert!(l.poll());
    let got = b.take();
    let by_id: alloc::collections::BTreeMap<u64, (u16, Value)> = got.iter().map(|(_, _, f)| f.as_ref().unwrap()).map(|(id, f)| (*id, status_of(f))).collect();
    assert_eq!(by_id.keys().copied().collect::<Vec<_>>(), (11..=18).collect::<Vec<_>>());
    assert_eq!(by_id[&11].0, 200, "{:?}", by_id[&11]);
    assert_eq!(by_id[&12].0, 403);
    assert!(by_id[&12].1["message"].as_str().unwrap().contains("read:bank:main"), "{:?}", by_id[&12]);
    assert_eq!(by_id[&13].0, 403);
    assert!(by_id[&13].1["message"].as_str().unwrap().contains("policy module"), "{:?}", by_id[&13]);
    assert_eq!((by_id[&14].0, by_id[&14].1["error"].as_str()), (403, Some("denied_by_policy")), "{:?}", by_id[&14]);
    assert_eq!(by_id[&15].0, 403);
    assert!(by_id[&15].1["message"].as_str().unwrap().contains("op:bank/delete"), "{:?}", by_id[&15]);
    assert_eq!(by_id[&16].0, 400);
    assert_eq!(by_id[&17].0, 404);
    assert_eq!(by_id[&18].0, 400);
    for (_, _, f) in &got {
        if let Some((_, Frame::GuardianResp { head, .. })) = f {
            assert!(!String::from_utf8_lossy(head).contains("access-control"), "no CORS for a cell");
        }
    }
    assert_eq!(l.stats.requests, 9, "the PUT and the eight calls");
    // nothing was written: the head is still the genesis
    b.req(19, head("GET", "/internal/space/bank:main/head", &hv(&h)), b"");
    l.poll();
    let got = b.take();
    let (st, body) = status_of(&got[0].2.as_ref().unwrap().1);
    assert_eq!((st, body["pos"].as_u64()), (200, Some(0)), "{body}");
}

#[test]
fn a_space_with_a_cedar_policy_fails_closed_until_the_policy_module() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    put_space(&mut b, &mut l, "shop:main", "permit(principal, action, resource);");
    let h = vouched(7, "wallet", "read:shop:main, op:shop/insert");
    b.req(1, head("GET", "/internal/space/shop:main/head", &hv(&h)), b"");
    b.req(2, head("POST", "/internal/space/shop:main/op", &hv(&h)), br#"{"id":"r-2","op":"insert","args":{"table":"accounts","id":"a","row":{"balance":1}}}"#);
    b.req(3, head("POST", "/internal/space/shop:main/query", &hv(&h)), br#"{"table":"accounts"}"#);
    l.poll();
    let got = b.take();
    let by_id: alloc::collections::BTreeMap<u64, (u16, Value)> = got.iter().map(|(_, _, f)| f.as_ref().unwrap()).map(|(id, f)| (*id, status_of(f))).collect();
    assert_eq!(by_id[&1].0, 200, "head needs no row decision");
    assert_eq!(by_id[&2].0, 403, "an op under a Cedar policy: refused, not allowed by accident ({:?})", by_id[&2]);
    assert_eq!(by_id[&3].0, 200);
    assert_eq!(by_id[&3].1["rows"].as_array().map(|a| a.len()), Some(0), "a query shows nothing it cannot decide: {:?}", by_id[&3]);
}

/// A node's clock (§5.2 (4)): monotonic ticks, wall time only once the gateway has told it.
struct Learning {
    mono: core::sync::atomic::AtomicU64,
    offset: core::sync::atomic::AtomicU64,
}
impl Clock for Learning {
    fn now_ms(&self) -> u64 {
        self.mono_ms() + self.offset.load(core::sync::atomic::Ordering::Relaxed)
    }
    fn mono_ms(&self) -> u64 {
        self.mono.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    }
    fn wall_known(&self) -> bool {
        self.offset.load(core::sync::atomic::Ordering::Relaxed) != 0
    }
    fn learn_unix_ms(&self, unix_ms: u64) {
        self.offset.store(unix_ms - self.mono.load(core::sync::atomic::Ordering::Relaxed), core::sync::atomic::Ordering::Relaxed);
    }
}

#[test]
fn a_node_without_a_clock_refuses_until_the_gateway_tells_the_time() {
    type L = DataLoop<MemStore<NoSink>, NoRunner, NoRunner, Learning, VouchPolicy>;
    let clock = Learning { mono: core::sync::atomic::AtomicU64::new(1000), offset: core::sync::atomic::AtomicU64::new(0) };
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, clock, vp(), Config::default());
    let (mut b, mut l): (Broker, L) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    b.session(1);
    l.poll();
    b.take();
    let auth = format!("Bearer {}", vt(1, "ops", "bank:main", "admin"));
    let body = json!({ "policy": "", "tables": { "accounts": { "columns": { "balance": "int" } } } }).to_string();
    // No x-uno-now, no clock: refused, nothing written.
    b.req(1, head("PUT", "/v1/spaces/bank:main", &[("authorization", &auth), ("content-type", "application/json")]), body.as_bytes());
    assert!(l.poll());
    let got = b.take();
    let (st, v) = status_of(got[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["error"].as_str()), (503, Some("no_clock")));
    // The ceiling registry (6b) does not wait for the clock: spark-serve registers before the deploy.
    b.req(11, head("PUT", "/internal/apps/1/ops", &[("content-type", "application/json")]), json!({"space_ticket": "read:bank:main"}).to_string().as_bytes());
    assert!(l.poll());
    let got = b.take();
    assert_eq!(status_of(got[0].2.as_ref().unwrap().1.borrow()).0, 200);
    assert!(!l.service.guardian.clock.wall_known());
    // The gateway's time on the request: learned, the request answered, the entry's `at` is wall time.
    let now = "1792000000000";
    b.req(2, head("PUT", "/v1/spaces/bank:main", &[("authorization", &auth), ("content-type", "application/json"), ("x-uno-now", now)]), body.as_bytes());
    assert!(l.poll());
    let got = b.take();
    let (st, _) = status_of(got[0].2.as_ref().unwrap().1.borrow());
    assert_eq!(st, 200);
    assert!(l.service.guardian.clock.wall_known());
    let wall = l.service.guardian.clock.now_ms();
    assert!((1_792_000_000_000..1_792_000_001_000).contains(&wall), "{wall}");
    // From here requests without the header are fine: the clock is known.
    let read = format!("Bearer {}", vt(1, "ops", "bank:main", "read"));
    b.req(3, head("GET", "/v1/spaces/bank:main/head", &[("authorization", &read)]), b"");
    assert!(l.poll());
    let got = b.take();
    let (st, v) = status_of(got[0].2.as_ref().unwrap().1.borrow());
    assert_eq!(st, 200, "{v}");
    // Nonsense values are not a clock: too small to be unix ms, or nanoseconds (2100 and beyond).
    let g2 = Guardian::new(MemStore::new(), NoRunner, NoRunner, Learning { mono: Default::default(), offset: Default::default() }, vp(), Config::default());
    let (mut b2, mut l2): (Broker, L) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g2, vp())) });
    b2.session(1);
    l2.poll();
    b2.take();
    for (i, bad) in ["12345", "1792000000000000000", "4102444800000", "-1", "now"].iter().enumerate() {
        b2.req(4 + i as u64, head("GET", "/v1/spaces/bank:main/head", &[("authorization", &read), ("x-uno-now", bad)]), b"");
        assert!(l2.poll());
        let got = b2.take();
        assert_eq!(status_of(got[0].2.as_ref().unwrap().1.borrow()).0, 503, "{bad}");
        assert!(!l2.service.guardian.clock.wall_known(), "{bad}");
    }
    b2.req(9, head("GET", "/v1/spaces/bank:main/head", &[("authorization", &read), ("x-uno-now", "4102444799999")]), b"");
    assert!(l2.poll());
    assert_eq!(status_of(b2.take()[0].2.as_ref().unwrap().1.borrow()).0, 404, "the last ms of 2099 is a time: the request is handled (no such space)");
    assert!(l2.service.guardian.clock.wall_known());
}

/// The vouch policy's tickets, every row decision allowed: ops need a policy that says yes.
struct OpenPolicy;
impl Policy for OpenPolicy {
    fn verify_ticket(&self, ticket: &str, check: Option<TicketCheck<'_>>) -> Result<Ticket, TicketError> {
        vp().verify_ticket(ticket, check)
    }
    fn attenuate(&self, t: &str, r: bool, u: Option<u64>) -> Result<String, TicketError> {
        vp().attenuate(t, r, u)
    }
    fn compile(&self, space: &str, policy: &str) -> Result<PolicyId, CompileError> {
        vp().compile(space, policy)
    }
    fn allow(&self, _: &str, _: &str, _: &Map<String, Value>, _: &str, _: Resource<'_>, _: &Value) -> bool {
        true
    }
}

/// A clock the test moves by hand (monotonic and wall alike).
struct Manual(core::sync::atomic::AtomicU64);
impl Clock for Manual {
    fn now_ms(&self) -> u64 {
        self.0.load(core::sync::atomic::Ordering::Relaxed)
    }
}

#[test]
fn an_op_runs_in_a_cell_outside_the_pd_and_its_request_waits() {
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops);
    b.session(1);
    l.poll();
    b.take();
    let admin = format!("Bearer {}", vt(1, "ops", "bank:main", "admin"));
    let auth = format!("Bearer {}", vt(1, "ops", "bank:main", "op"));
    let read = format!("Bearer {}", vt(1, "ops", "bank:main", "read"));
    let hs = [("authorization", auth.as_str()), ("content-type", "application/json")];
    let def = json!({
        "policy": "",
        "owner": 1,
        "tables": { "accounts": { "columns": { "balance": "int" } } },
        "ops": { "credit": { "reads": ["accounts/{to}"], "writes": ["accounts/{to}.balance"], "lang": "js",
                             "code": "export function apply({args, rows}) { return {}; }" } }
    });
    let one = |b: &mut Broker, l: &mut OpLoop, id: u64, path: &str, body: Value| -> (u16, Value) {
        b.req(id, head("POST", path, &hs), body.to_string().as_bytes());
        l.poll();
        let got = b.take();
        assert_eq!(got.len(), 1, "one answer to {id}");
        status_of(got[0].2.as_ref().unwrap().1.borrow())
    };
    b.req(1, head("PUT", "/v1/spaces/bank:main", &[("authorization", &admin), ("content-type", "application/json")]), def.to_string().as_bytes());
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 200);
    let op = "/v1/spaces/bank:main/op";
    assert_eq!(one(&mut b, &mut l, 2, op, json!({"op": "insert", "args": {"table": "accounts", "id": "alice", "row": {"balance": 1}}, "id": "i1"})).0, 200);

    // The custom op: no answer yet — a job for the manager, the request parked.
    b.req(3, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c1"}).to_string().as_bytes());
    l.poll();
    assert!(b.take().is_empty(), "nothing is answered while the cell runs");
    let jobs = l.take_op_jobs();
    assert_eq!((jobs.len(), l.parked_ops(), l.stats.ops_deferred), (1, 1, 1));
    let (j1, job) = (&jobs[0].0, &jobs[0].1);
    assert_eq!((job.lang.as_str(), job.input["rows"]["accounts/alice"]["balance"].as_u64(), job.input["args"]["to"].as_str()), ("js", Some(1), Some("alice")));
    assert!(job.code.contains("apply") && job.code_hash.starts_with("sha256:"));
    assert!(l.take_op_jobs().is_empty(), "a job is handed out once");

    // The rows change while the cell runs: its result is for old rows — the op is asked again.
    assert_eq!(one(&mut b, &mut l, 4, op, json!({"op": "update", "args": {"table": "accounts", "id": "alice", "set": {"balance": 2}}, "id": "u1"})).0, 200);
    assert!(!l.op_result(*j1, Ok(json!({"ok": true, "set": {"accounts/alice": {"balance": 100}}}))));
    assert!(b.take().is_empty());
    let jobs = l.take_op_jobs();
    assert_eq!((jobs.len(), l.stats.ops_rerun), (1, 1));
    let j2 = jobs[0].0;
    assert_ne!(j2, *j1);
    assert_eq!(jobs[0].1.input["rows"]["accounts/alice"]["balance"], 2, "the new round reads the new rows");
    // The second result fits: the request is answered and the write is the op's.
    assert!(l.op_result(j2, Ok(json!({"ok": true, "set": {"accounts/alice": {"balance": 3}}}))));
    let got = b.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].2.as_ref().unwrap().0, 3, "the parked request's id");
    assert_eq!(status_of(got[0].2.as_ref().unwrap().1.borrow()).0, 200);
    b.req(5, head("GET", "/v1/spaces/bank:main/head", &[("authorization", &read)]), b"");
    l.poll();
    let (st, v) = status_of(b.take()[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["pos"].as_u64()), (200, Some(3)), "three writes: insert, update, the op — {v}");
    assert_eq!(l.parked_ops(), 0);

    // The op refuses: its answer is the request's.
    b.req(6, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c2"}).to_string().as_bytes());
    l.poll();
    let j = l.take_op_jobs()[0].0;
    assert!(l.op_result(j, Ok(json!({"ok": false, "error": "check_failed", "message": "no"}))));
    let (st, v) = status_of(b.take()[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["error"].as_str()), (422, Some("check_failed")));

    // Rows that keep changing: after OP_ROUNDS_MAX rounds the request is a 409.
    b.req(7, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c3"}).to_string().as_bytes());
    l.poll();
    let mut j = l.take_op_jobs()[0].0;
    for n in 0..OP_ROUNDS_MAX {
        assert_eq!(one(&mut b, &mut l, 100 + n as u64, op, json!({"op": "update", "args": {"table": "accounts", "id": "alice", "set": {"balance": 10 + n}}, "id": format!("r{n}")})).0, 200);
        let answered = l.op_result(j, Ok(json!({"ok": true, "set": {"accounts/alice": {"balance": 50}}})));
        if n + 1 < OP_ROUNDS_MAX {
            assert!(!answered);
            j = l.take_op_jobs()[0].0;
        } else {
            assert!(answered);
        }
    }
    let (st, v) = status_of(b.take()[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["error"].as_str(), l.stats.ops_conflicts), (409, Some("conflict"), 1));

    // No answer from the cell in time: 503, nothing written.
    b.req(8, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c4"}).to_string().as_bytes());
    l.poll();
    let j = l.take_op_jobs()[0].0;
    l.service.guardian.clock.0.fetch_add(OP_TIMEOUT_MS + 1, core::sync::atomic::Ordering::Relaxed);
    l.poll();
    let (st, v) = status_of(b.take()[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["error"].as_str(), l.stats.ops_timed_out, l.parked_ops()), (503, Some("unavailable"), 1, 0));
    assert!(!l.op_result(j, Ok(json!({"ok": true, "set": {}}))), "a late result is nobody's");
    assert!(b.take().is_empty());

    // The session goes: the parked request and its job go with it.
    b.req(9, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c5"}).to_string().as_bytes());
    l.poll();
    let j = l.take_op_jobs()[0].0;
    b.session(2);
    l.poll();
    b.take();
    assert_eq!(l.parked_ops(), 0);
    assert!(!l.op_result(j, Ok(json!({"ok": true, "set": {}}))));
    assert!(b.take().is_empty());
}

#[test]
fn an_answer_that_does_not_fit_the_ring_is_a_refusal_the_app_can_act_on() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    // A policy text just under the request limits (the body ≤ MAX_BODY, the ring message ≤
    // DATA_MSG_MAX), stored twice (genesis, then schema): the journal's answer is over the limit.
    let policy = "/".repeat((1 << 20) - 2048);
    put_space(&mut b, &mut l, "big:main", &policy);
    put_space(&mut b, &mut l, "big:main", &policy);
    let admin = format!("Bearer {}", vt(1, "ops", "big:main", "admin"));
    b.req(1, head("GET", "/v1/spaces/big:main/log", &[("authorization", &admin)]), b"");
    assert!(l.poll());
    let got = b.take();
    let (st, body) = status_of(&got[0].2.as_ref().unwrap().1);
    assert_eq!(st, 503, "{body}");
    assert!(body["message"].as_str().unwrap().contains("ask for less"), "{body}");
    assert!(spark_proto::encode(1, &got[0].2.as_ref().unwrap().1).len() <= DATA_MSG_MAX);
    // and a narrower question fits
    let read = format!("Bearer {}", vt(1, "ops", "big:main", "read"));
    b.req(2, head("GET", "/v1/spaces/big:main/head", &[("authorization", &read)]), b"");
    assert!(l.poll());
    let got = b.take();
    let (st, body) = status_of(&got[0].2.as_ref().unwrap().1);
    assert_eq!(st, 200, "{body}");
    assert!(body["pos"].as_u64().is_some_and(|p| p >= 1), "{body}");
}

#[test]
fn repl_is_closed_at_once_and_the_other_lines_messages_are_skipped() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    b.repl(3, b"REPL hello");
    b.repl(3, b""); // the gateway closing it: nothing to answer
    b.send(MsgHdr::new(spark_bmsg::K_INVOKE, 0), &[1, 2, 3]); // the invocation link's kind: not ours
    b.send(MsgHdr::new(K_SESSION, 0), &[9]); // a session mark with a payload: malformed
    b.req(5, head("GET", "/v1/whoami", &[]), b"");
    assert!(l.poll());
    let got = b.take();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(matches!(&got[0].2, Some((0, Frame::Repl { conn: 3, data })) if data.is_empty()), "{:?}", got[0]);
    assert_eq!(status_of(&got[1].2.as_ref().unwrap().1).0, 403, "no ticket at all is refused, not served");
    assert_eq!((l.stats.repl_closed, l.stats.bad_msgs, l.stats.requests), (1, 2, 1));
}

#[test]
fn a_new_session_drops_what_the_old_one_was_owed_and_a_broker_restart_drops_the_session() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    // the gateway's requests arrive; before the guardian is polled, the session changes
    b.req(1, head("GET", "/v1/whoami", &[]), b"");
    b.session(2);
    assert!(l.poll());
    let got = b.take();
    // request 1 belonged to session 1: it is answered (it was read under session 1) — but
    // nothing of it survives the session mark: the ACK and Hello of session 2 come after.
    let kinds: Vec<u32> = got.iter().map(|g| g.0).collect();
    assert_eq!(kinds.last(), Some(&K_FRAME));
    assert!(got.iter().any(|g| g.0 == K_SESSION_ACK && g.1 == 2));
    assert_eq!(l.session(), Some(2));
    assert_eq!(l.stats.sessions, 2);

    // the broker dies and is restarted by the manager: rings reset, the start count moves
    b.req(3, head("GET", "/v1/whoami", &[]), b"");
    b.start();
    assert!(!l.poll(), "nothing to say to a broker that just started: it has no session");
    assert_eq!(l.session(), None);
    assert_eq!((l.stats.broker_restarts, l.stats.link_downs), (1, 1));
    assert!(b.take().is_empty());
    // and the new life works from position zero
    b.session(1);
    assert!(l.poll());
    let got = b.take();
    assert_eq!((got[0].0, got[0].1), (K_SESSION_ACK, 1));
    assert!(matches!(got[1].2, Some((0, Frame::Hello { .. }))));
    assert!(!l.broken);
}

#[test]
fn link_down_drops_the_session_and_requests_without_one_are_ignored() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    b.send(MsgHdr::new(K_LINK_DOWN, 0), &[]);
    b.req(4, head("GET", "/v1/whoami", &[]), b"");
    let _ = l.poll();
    assert!(b.take().is_empty(), "no session: nothing is answered");
    assert_eq!(l.session(), None);
    assert_eq!(l.stats.requests, 0);
}

#[test]
fn vouch_tickets_are_narrow_and_biscuits_are_refused() {
    let p = vp();
    let chk = |op, space| Some(TicketCheck { now_s: 1, operation: op, space });
    let t = p.verify_ticket(&vt(7, "wallet", "bank:main", "read"), chk("read", Some("bank:main"))).unwrap();
    assert_eq!((t.user.as_str(), t.app.as_str(), &t.spaces[..], &t.rights[..]), ("fn:7:wallet", "wallet", &["bank:main".to_string()][..], &["read".to_string()][..]));
    assert_eq!(t.stable_until, None, "one per call: not cached");
    assert_eq!(p.verify_ticket(&vt(7, "wallet", "bank:main", "read"), chk("read", Some("bank:other"))), Err(TicketError::WrongSpace));
    assert!(matches!(p.verify_ticket(&vt(7, "wallet", "bank:main", "read"), chk("op", Some("bank:main"))), Err(TicketError::Denied(_))));
    assert!(matches!(p.verify_ticket("EqAB.something", None), Err(TicketError::Invalid(m)) if m.contains("policy module")));
    // Sealed with the right key, and still not a vouch: the fields are checked too.
    assert!(matches!(p.verify_ticket(&p.ticket(0, "wallet", "bank:main", "read", 9), None), Err(TicketError::Invalid(_))));
    assert!(matches!(p.verify_ticket(&p.ticket(7, "wallet", "bank:main", "delete", 9), None), Err(TicketError::Invalid(_))));
    assert!(matches!(p.verify_ticket(&p.ticket(7, "Wallet!", "bank:main", "read", 9), None), Err(TicketError::Invalid(_))));
    assert!(!p.allow("s", "p", &Map::new(), "insert", Resource { table: "t", id: "i", row: None }, &Value::Null));
    assert!(p.compile("s", "permit(principal, action, resource);").is_ok());
}

/// Vouch sealing: a vouch ticket is the node's own — a string that looks like one is not one. Forged
/// (the old unsealed form, another key's seal, a field changed under a good seal), expired, for
/// another space: refused as a ticket of the data service is refused.
#[test]
fn a_vouch_ticket_verifies_only_under_the_nodes_own_seal_and_until_it_expires() {
    let p = vp();
    let now = 1_792_000_000;
    let chk = |op, space| Some(TicketCheck { now_s: now, operation: op, space });
    let good = p.ticket(7, "wallet", "bank:main", "admin", now + VOUCH_TTL_S);
    assert_eq!(p.verify_ticket(&good, chk("admin", Some("bank:main"))).unwrap().expires, Some(now + VOUCH_TTL_S));
    let invalid = |t: &str, what: &str| match p.verify_ticket(t, chk("admin", Some("bank:main"))) {
        Err(e @ TicketError::Invalid(_)) => assert_eq!(e.code(), "ticket_invalid", "{what}"),
        other => panic!("{what}: {other:?}"),
    };
    invalid("vouch:7:wallet:bank:main:admin", "the unsealed form of before");
    invalid(&VouchPolicy::new([0x33; 32]).ticket(7, "wallet", "bank:main", "admin", now + VOUCH_TTL_S), "another key's seal");
    invalid(&good.replacen("vouch:7:", "vouch:8:", 1), "another account under the seal");
    invalid(&good.replacen(":wallet:", ":admin:", 1), "another app under the seal");
    invalid(&good.replacen(&format!(":{}:", now + VOUCH_TTL_S), &format!(":{}:", u64::MAX / 2), 1), "a later expiry under the seal");
    let (unsealed, seal) = good.rsplit_once(':').unwrap();
    invalid(unsealed, "no seal");
    invalid(&format!("{unsealed}:{}", seal.to_uppercase()), "the seal in other letters");
    invalid(&format!("{unsealed}:{}", &seal[..63]), "a seal cut short");
    invalid("vouch:", "nothing");
    // Expired: the replay window is the ticket's life, as host N's service tickets.
    let old = p.ticket(7, "wallet", "bank:main", "admin", now - 1);
    assert_eq!(p.verify_ticket(&old, chk("admin", Some("bank:main"))), Err(TicketError::Expired));
    assert!(p.verify_ticket(&p.ticket(7, "wallet", "bank:main", "admin", now), chk("admin", Some("bank:main"))).is_ok(), "valid through its last second");
    // Another space, another right: refused although the seal is good.
    assert_eq!(p.verify_ticket(&good, chk("admin", Some("bank:other"))), Err(TicketError::WrongSpace));
    assert!(matches!(p.verify_ticket(&p.ticket(7, "wallet", "bank:main", "read", now + 9), chk("admin", Some("bank:main"))), Err(TicketError::Denied(_))));
    // An app's name with ':' cannot shift the fields: the seal covers them, and they are read from the right.
    let odd = p.ticket(7, "a:b", "bank:main", "read", now + 9);
    let t = p.verify_ticket(&odd, chk("read", Some("bank:main"))).unwrap();
    assert_eq!((t.user.as_str(), t.spaces[0].as_str()), ("fn:7:a:b", "bank:main"));
    // The node's policy with the module in front: vouch tickets are still the seal's.
    let node: NodePolicy<VouchPolicy> = NodePolicy::new(VouchPolicy::new([0x33; 32]), p);
    assert!(node.verify_ticket(&good, chk("admin", Some("bank:main"))).is_ok());
    assert!(matches!(node.verify_ticket("vouch:7:wallet:bank:main:admin", chk("admin", Some("bank:main"))), Err(TicketError::Invalid(_))));
}

/// Vouch sealing over the data link: the public path takes no vouch it did not mint (it took any
/// `vouch:` before — the admin of every space), a vouched call takes no `vouch:` as the user's
/// ticket, and what the service mints is what its policy verifies.
#[test]
fn the_node_refuses_vouch_tickets_it_did_not_mint() {
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, OpenPolicy, Config::default());
    let svc = Service::new(g, vp());
    let now = Fixed.now_ms() / 1000;
    let public = |method: &str, path: &str, bearer: Option<&str>, body: &str| -> (u16, Value) {
        let headers = bearer.map(|b| vec![("authorization".to_string(), format!("Bearer {b}"))]).unwrap_or_default();
        let a = svc.handle(&Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.as_bytes().to_vec() });
        (a.status, serde_json::from_slice(&a.body).unwrap_or(Value::Null))
    };
    let def = r#"{"tables":{"tasks":{}},"policy":"permit(principal, action, resource);","owner":7}"#;
    let refused = |(st, v): (u16, Value), code: &str, what: &str| assert_eq!((st, v["error"].as_str()), (403, Some(code)), "{what}: {v}");
    // Forged, missing, expired, another space: nothing is created.
    refused(public("PUT", "/v1/spaces/todo%3Amain", Some("vouch:1:ops:todo:main:admin"), def), "ticket_invalid", "the unsealed form");
    refused(public("PUT", "/v1/spaces/todo%3Amain", Some(&VouchPolicy::new([1; 32]).ticket(1, "ops", "todo:main", "admin", now + 60)), def), "ticket_invalid", "another key");
    refused(public("PUT", "/v1/spaces/todo%3Amain", None, def), "ticket_invalid", "no ticket");
    refused(public("PUT", "/v1/spaces/todo%3Amain", Some(&vp().ticket(1, "ops", "todo:main", "admin", now - 1)), def), "ticket_expired", "expired");
    refused(public("PUT", "/v1/spaces/todo%3Amain", Some(&vp().ticket(1, "ops", "todo:other", "admin", now + 60)), def), "wrong_space", "another space");
    assert!(svc.guardian.meta("todo:main").unwrap().is_none(), "nothing was created");
    // The node's own (in a test: the same key) passes until it expires.
    let mine = vp().ticket(1, "ops", "todo:main", "admin", now + VOUCH_TTL_S);
    assert_eq!(public("PUT", "/v1/spaces/todo%3Amain", Some(&mine), def).0, 200);
    // A function's call: minted here, verified by the policy.
    let call = |ticket: Option<&str>| -> (u16, Value) {
        let mut headers = vec![("x-uno-account".to_string(), "7".to_string()), ("x-uno-app".into(), "todo".into()), ("x-uno-invocation".into(), "9".into()), ("x-uno-ceiling".into(), "read:todo:main".into())];
        if let Some(t) = ticket {
            headers.push(("x-uno-ticket".into(), t.into()));
        }
        let a = svc.handle(&Request { method: "GET".into(), path: "/internal/space/todo:main/head".into(), query: String::new(), headers, body: vec![] });
        (a.status, serde_json::from_slice(&a.body).unwrap_or(Value::Null))
    };
    assert_eq!(call(None).0, 200, "the minted vouch passes");
    // A user's bearer that is a vouch — forged or the node's own — never stands for the user.
    refused(call(Some("vouch:7:admin:todo:main:read")), "ticket_invalid", "a forged vouch as the user's ticket");
    refused(call(Some(&vp().ticket(7, "admin", "todo:main", "read", now + 60))), "ticket_invalid", "a sealed vouch as the user's ticket");
    // A service whose key is not its policy's: every vouched call refused (fail closed).
    let other = Service::new(Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, OpenPolicy, Config::default()), VouchPolicy::new([1; 32]));
    let a = other.handle(&Request { method: "GET".into(), path: "/internal/space/todo:main/head".into(), query: String::new(), headers: vec![("x-uno-account".into(), "7".into()), ("x-uno-app".into(), "todo".into()), ("x-uno-invocation".into(), "9".into()), ("x-uno-ceiling".into(), "read:todo:main".into())], body: vec![] });
    assert_eq!(a.status, 403);
}

#[test]
fn an_answer_written_before_the_broker_restarted_is_skipped_not_misread() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    // a request the guardian answers into the ring — and the broker dies before reading it
    b.req(5, head("GET", "/v1/whoami", &[]), b"");
    assert!(l.poll());
    // the new life: our ring reset, the guardian's joined at its tail (the answer and the old ACK
    // are behind the join); the guardian's writer is untouched
    b.start();
    assert!(b.take().is_empty(), "the previous life's messages are not read");
    // the guardian learns of it at its next poll and the new session goes through cleanly
    b.session((2 << 16 << 32) + 1);
    assert!(l.poll());
    let got = b.take();
    assert_eq!(got.len(), 2, "exactly ACK + Hello, nothing stale: {got:?}");
    assert_eq!((got[0].0, got[0].1), (K_SESSION_ACK, (2 << 16 << 32) + 1));
    assert!(matches!(got[1].2, Some((0, Frame::Hello { .. }))));
    assert_eq!((l.stats.broker_restarts, l.stats.link_downs, l.stats.sessions), (1, 1, 2));
    // and the ring to the broker is whole for the guardian: a full-size answer fits
    put_space(&mut b, &mut l, "bank:main", "");
}

// ---------------------------------------------------------------- the copy (repl.rs)

mod copy {
    //! The guardian with a copy: the data loop's tunnel to a real keeper (`uno_repl::recv::Server`
    //! on localhost), a gateway played by hand that opens a TCP connection per `conn` as
    //! `spark-gw`'s `on_repl` does, and a clock the test advances.

    use super::*;
    use crate::repl::{Copy, CopyConfig, EngineConfig, ReplSink, Status};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use uno_guardian_core::{JournalSink, MemSink};
    use uno_repl::recv::{self, Server};
    use uno_repl::sign::NodeKey;

    const PSK: [u8; 32] = [7; 32];
    const STREAM: &str = "node-a";

    fn node_key() -> NodeKey {
        NodeKey::from_seed(&[1; 32])
    }
    fn keeper_key() -> NodeKey {
        NodeKey::from_seed(&[2; 32])
    }
    fn random() -> [u8; 32] {
        static N: AtomicU64 = AtomicU64::new(1);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let mut e = [0x5au8; 32];
        e[..8].copy_from_slice(&n.to_le_bytes());
        e
    }

    struct Ticking(Arc<AtomicU64>);
    impl Clock for Ticking {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    type CopyLoop = DataLoop<MemStore<ReplSink<Arc<MemSink>>>, NoRunner, NoRunner, Ticking, VouchPolicy>;

    fn copy_config(strict: bool) -> CopyConfig {
        let mut engine = EngineConfig::new(PSK, node_key(), keeper_key().public(), STREAM);
        engine.read_timeout_ms = 2_000;
        engine.backoff_max_ms = 200;
        CopyConfig { engine, strict, timeout_ms: 500, random }
    }

    /// The guardian over `sink` with a copy; the store replayed, the copy started.
    fn copy_loop(sink: Arc<MemSink>, strict: bool, clock: Arc<AtomicU64>) -> (Broker, CopyLoop, Arc<Copy>) {
        let copy = Copy::new(copy_config(strict));
        let (store, _replayed) = MemStore::with_sink(ReplSink::new(sink, copy.clone())).expect("replay");
        copy.start().expect("the copy starts");
        let g = Guardian::new(store, NoRunner, NoRunner, Ticking(clock), vp(), Config::default());
        let (b, mut l) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
        l.attach_copy(copy.clone());
        (b, l, copy)
    }

    struct Keeper {
        server: Arc<Server>,
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }
    impl Keeper {
        fn start(dir: &std::path::Path) -> Keeper {
            Keeper::start_with(dir, |_| {})
        }
        fn start_with(dir: &std::path::Path, tune: impl FnOnce(&mut recv::Config)) -> Keeper {
            let mut cfg = recv::Config::new(PSK, keeper_key(), vec![node_key().public()], dir.to_path_buf());
            cfg.quiet = std::env::var("E2E_LOUD").is_err();
            cfg.read_timeout = Duration::from_millis(500);
            tune(&mut cfg);
            let server = Server::new(cfg);
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let (s2, st2) = (server.clone(), stop.clone());
            let thread = std::thread::spawn(move || s2.serve(listener, &st2).unwrap());
            Keeper { server, addr, stop, thread: Some(thread) }
        }
        fn stop(mut self) {
            self.stop.store(true, Ordering::Relaxed);
            self.thread.take().unwrap().join().unwrap();
        }
        fn lsn(&self) -> u64 {
            self.server.state(STREAM).map(|(l, _)| l).unwrap_or(0)
        }
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("uno-guardian-copy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    type Got = Vec<(u32, u64, Option<(u64, Frame)>)>;

    /// The gateway's `on_repl`: a TCP connection to the keeper per `conn`, opened on the first
    /// segment, closed on an empty one; the keeper's bytes come back as segments.
    struct Gateway {
        addr: SocketAddr,
        socks: alloc::collections::BTreeMap<u32, TcpStream>,
        /// Segments vanish (the link to the keeper is dead).
        dead: bool,
        /// The keeper cannot be reached: a new connection is closed at once (`spark-gw`'s
        /// `on_repl` when its TCP connect fails or it has no keeper).
        refuse: bool,
        clock: Arc<AtomicU64>,
    }

    impl Gateway {
        fn new(addr: SocketAddr, clock: Arc<AtomicU64>) -> Gateway {
            Gateway { addr, socks: Default::default(), dead: false, refuse: false, clock }
        }

        /// One round: the loop polled, the guardian's frames taken — `Repl` segments shuttled,
        /// the rest returned; then the keeper's bytes fed back.
        fn turn(&mut self, b: &mut Broker, l: &mut CopyLoop) -> Got {
            l.poll();
            let got = b.take();
            let rest = self.shuttle(b, got);
            let mut closed = Vec::new();
            for (conn, s) in self.socks.iter_mut() {
                let mut buf = [0u8; 65536];
                match std::io::Read::read(s, &mut buf) {
                    Ok(0) => closed.push(*conn),
                    Ok(n) => b.repl(*conn, &buf[..n]),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    Err(_) => closed.push(*conn),
                }
            }
            for c in closed {
                self.socks.remove(&c);
                b.repl(c, &[]);
            }
            self.clock.fetch_add(1, Ordering::Relaxed);
            rest
        }

        /// The guardian's frames: `Repl` segments to the keeper's sockets, the rest returned.
        fn shuttle(&mut self, b: &mut Broker, got: Got) -> Got {
            let mut rest = Vec::new();
            for item in got {
                let Some((_, Frame::Repl { conn, data })) = &item.2 else {
                    rest.push(item);
                    continue;
                };
                if self.dead {
                    continue;
                }
                if data.is_empty() {
                    self.socks.remove(conn);
                    continue;
                }
                if self.refuse && !self.socks.contains_key(conn) {
                    b.repl(*conn, &[]);
                    continue;
                }
                if !self.socks.contains_key(conn) {
                    match TcpStream::connect(self.addr) {
                        Ok(s) => {
                            s.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
                            s.set_nodelay(true).unwrap();
                            self.socks.insert(*conn, s);
                        }
                        Err(_) => {
                            b.repl(*conn, &[]);
                            continue;
                        }
                    }
                }
                if std::io::Write::write_all(self.socks.get_mut(conn).unwrap(), data).is_err() {
                    self.socks.remove(conn);
                    b.repl(*conn, &[]);
                }
            }
            rest
        }

        /// Turns until `done` (with everything the guardian answered so far) or the wall budget.
        fn run_until(&mut self, b: &mut Broker, l: &mut CopyLoop, budget: Duration, done: impl Fn(&CopyLoop, &Got) -> bool) -> Got {
            let t = Instant::now();
            let mut all = Vec::new();
            while t.elapsed() < budget {
                all.extend(self.turn(b, l));
                if done(l, &all) {
                    return all;
                }
            }
            panic!("not done in {budget:?}: {} frames, copy {:?}", all.len(), l.copy().and_then(|c| c.status()));
        }

        /// The keeper's end of the tunnel goes away (the gateway tells the node).
        fn cut(&mut self, b: &mut Broker) {
            let conns: Vec<u32> = self.socks.keys().copied().collect();
            self.socks.clear();
            for c in conns {
                b.repl(c, &[]);
            }
        }
    }

    fn resp(got: &Got, id: u64) -> Option<(u16, Value, Vec<(String, String)>)> {
        got.iter().find_map(|(_, _, f)| match f {
            Some((i, Frame::GuardianResp { head, body })) if *i == id => {
                let h: Value = serde_json::from_slice(head).unwrap();
                let headers = h["headers"].as_array().unwrap().iter().map(|p| (p[0].as_str().unwrap().to_string(), p[1].as_str().unwrap().to_string())).collect();
                Some((h["status"].as_u64().unwrap() as u16, serde_json::from_slice(body).unwrap_or(Value::Null), headers))
            }
            _ => None,
        })
    }

    fn put_space_req(b: &mut Broker, id: u64, space: &str) {
        let auth = format!("Bearer {}", vt(1, "ops", space, "admin"));
        let body = json!({ "policy": "", "tables": { "accounts": { "columns": { "balance": "int" } } }, "owner": 7 });
        b.req(id, head("PUT", &format!("/v1/spaces/{space}"), &[("authorization", &auth), ("content-type", "application/json")]), body.to_string().as_bytes());
    }

    fn synced(l: &CopyLoop) -> bool {
        l.copy().and_then(|c| c.status()) == Some(Status::Synced)
    }

    /// A session: the ack, the Hello (returned: its system label) — and the copy's first
    /// segment, which goes to the gateway (the engine connects as soon as there is a link).
    fn session(gw: &mut Gateway, b: &mut Broker, l: &mut CopyLoop, n: u64) -> String {
        b.session(n);
        l.poll();
        let got = b.take();
        let hello = match &got[1].2 {
            Some((0, Frame::Hello { system, .. })) => core::str::from_utf8(system).unwrap().to_string(),
            other => panic!("{other:?}"),
        };
        gw.shuttle(b, got);
        hello
    }

    #[test]
    fn hello_claims_repl_and_a_write_is_answered_once_the_keeper_acknowledged_it() {
        let dir = tmp("ack");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        let hello = session(&mut gw, &mut b, &mut l, 1);
        assert!(hello.contains(spark_proto::CAP_GUARDIAN) && hello.contains(spark_proto::CAP_REPL), "{hello}");
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        assert_eq!(l.stats.repl_conns, 1, "{:?}", copy.with_engine(|e| e.last_error().map(|s| s.to_string())));

        put_space_req(&mut b, 7, "bank:main");
        // The answer is not out before the keeper's ACK: one poll without the shuttle.
        l.poll();
        let early = b.take();
        assert!(!early.iter().any(|(_, _, f)| matches!(f, Some((7, _)))), "answered before the ACK: {early:?}");
        assert_eq!(l.stats.copy_waits, 1);
        gw.shuttle(&mut b, early); // the batch, on to the keeper (dropping it breaks the link)
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        let (st, body, headers) = resp(&got, 7).unwrap();
        assert!(st == 201 || st == 200, "{st} {body}");
        assert!(headers.contains(&("x-uno-durability".into(), "node+copy".into())), "{headers:?}");
        let (last, chain_head) = copy.chain_head();
        assert!(last >= 1);
        assert_eq!(k.lsn(), last);
        assert_eq!(k.server.state(STREAM).unwrap().1, chain_head, "the keeper's chain is ours");
        assert_eq!(sink.batches().len() as u64, last);

        // A read rests on everything appended so far — all acknowledged: answered at once.
        let h = vouched(7, "wallet", "read:bank:main");
        b.req(8, head("GET", "/internal/space/bank:main/head", &hv(&h)), b"");
        l.poll();
        let got = b.take();
        let (st, _, headers) = resp(&got, 8).unwrap();
        assert_eq!(st, 200);
        assert!(headers.contains(&("x-uno-durability".into(), "node+copy".into())), "{headers:?}");
        assert_eq!(l.stats.copy_waits, 1);
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_refuses_at_the_deadline_while_the_keeper_is_away() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.dead = true;
        session(&mut gw, &mut b, &mut l, 1);
        put_space_req(&mut b, 7, "bank:main");
        // Written on the node, not confirmed by the copy: the answer waits, then is refused.
        l.poll();
        assert_eq!(copy.chain_head().0, 1, "the batch is in the journal");
        assert_eq!(l.stats.copy_waits, 1);
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        let (st, body, headers) = resp(&got, 7).unwrap();
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(headers.contains(&("retry-after".into(), "1".into())), "{headers:?}");
        assert!(body["message"].as_str().unwrap().contains("did not confirm"), "{body}");
        assert!(clock.load(Ordering::Relaxed) >= 1_000 + 500, "not before the deadline");
        assert_eq!(l.stats.copy_unavailable, 1);
        // the console: declared away after the late ACK — for which lsn, after how long
        let notes = l.take_copy_notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        let waited: u64 = notes[0].strip_prefix("copy: the keeper is away: no ACK for lsn 1 in ").and_then(|r| r.split(' ').next()).and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("{}", notes[0]));
        assert!(waited >= 500 && notes[0].contains("(the copy's timeout 500 ms) (keeper at lsn 0, ours 1)"), "{}", notes[0]);
        // A failed request writes nothing and is not held: answered at once, no durability claim.
        b.req(9, head("GET", "/internal/nope", &[]), b"");
        l.poll();
        let got = b.take();
        let (st, _, headers) = resp(&got, 9).unwrap();
        assert_eq!(st, 404);
        assert!(!headers.iter().any(|(k, _)| k == "x-uno-durability"));
    }

    #[test]
    fn degrade_answers_at_the_deadline_with_node_durability() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new());
        let (mut b, mut l, _copy) = copy_loop(sink.clone(), false, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.dead = true;
        session(&mut gw, &mut b, &mut l, 1);
        put_space_req(&mut b, 7, "bank:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        let (st, _, headers) = resp(&got, 7).unwrap();
        assert!(st == 201 || st == 200);
        assert!(headers.contains(&("x-uno-durability".into(), "node".into())), "{headers:?}");
        assert_eq!(l.stats.copy_unavailable, 0);
    }

    #[test]
    fn a_cut_tunnel_is_reopened_with_a_new_conn() {
        let dir = tmp("cut");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        put_space_req(&mut b, 7, "a:main");
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        gw.cut(&mut b);
        l.poll();
        assert_eq!(copy.status(), Some(Status::Connecting));
        // Strict, the keeper known away: a write meanwhile is refused before it is made.
        let at = copy.chain_head().0;
        put_space_req(&mut b, 9, "c:main");
        l.poll();
        let (st, body, _) = resp(&b.take(), 9).expect("refused at once");
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(body["message"].as_str().unwrap().contains("nothing was written"), "{body}");
        assert_eq!(copy.chain_head().0, at, "not in the journal");
        // The retry comes after the backoff; back and caught up, a write waits for its ACK again.
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| !l.copy_down());
        put_space_req(&mut b, 8, "b:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 8).is_some());
        let (st, _, headers) = resp(&got, 8).unwrap();
        assert!(st == 201 || st == 200);
        assert!(headers.contains(&("x-uno-durability".into(), "node+copy".into())), "{headers:?}");
        assert_eq!(l.stats.repl_conns, 2);
        assert_eq!(k.lsn(), copy.chain_head().0);
        assert!(gw.socks.contains_key(&2) && !gw.socks.contains_key(&1));
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restart_continues_the_chain_from_the_checkpoints_header() {
        let dir = tmp("restart");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::with_checkpoints(2));
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main"), (9, "c:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        let (last, head) = copy.chain_head();
        assert_eq!(last, 3);
        assert!(sink.checkpoints() >= 1, "a checkpoint (with the chain head in its blob) was taken");
        assert_eq!(k.lsn(), 3);
        gw.cut(&mut b);
        drop(l);

        // The node restarts over the durable journal: the chain head comes from the checkpoint
        // blob, the batches after it are folded on; the keeper's STATE matches — no fork.
        let sink2 = Arc::new(sink.restarted());
        let (mut b2, mut l2, copy2) = copy_loop(sink2.clone(), true, clock.clone());
        assert_eq!(copy2.chain_head(), (last, head));
        let mut gw2 = Gateway::new(k.addr, clock.clone());
        session(&mut gw2, &mut b2, &mut l2, 2);
        gw2.run_until(&mut b2, &mut l2, Duration::from_secs(5), |l, _| synced(l));
        put_space_req(&mut b2, 10, "d:main");
        let got = gw2.run_until(&mut b2, &mut l2, Duration::from_secs(5), |_, g| resp(g, 10).is_some());
        assert_eq!(resp(&got, 10).unwrap().0 / 100, 2);
        assert_eq!(k.lsn(), 4);
        assert_eq!(copy2.chain_head().0, 4);
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The clock's ms since `t` (the test clock moves 1 ms per turn of the gateway).
    fn since(clock: &AtomicU64, t: u64) -> u64 {
        clock.load(Ordering::Relaxed) - t
    }

    fn durability(headers: &[(String, String)]) -> Option<&str> {
        headers.iter().find(|(k, _)| k == "x-uno-durability").map(|(_, v)| v.as_str())
    }

    /// A read of `bank:main` (it rests on everything appended so far).
    fn read_req(b: &mut Broker, id: u64) {
        let h = vouched(7, "wallet", "read:bank:main");
        b.req(id, head("GET", "/internal/space/bank:main/head", &hv(&h)), b"");
    }

    /// Keeper unreachable: the gateway cannot reach the keeper (it closes the copy's tunnel at once). Under
    /// `degrade` a write and a read are answered in the same turn with `node`: nothing waits for
    /// the copy's timeout.
    #[test]
    fn degrade_with_the_keeper_unreachable_answers_writes_and_reads_at_once() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(Arc::new(MemSink::new()), false, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.refuse = true;
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| l.copy_down());
        assert_eq!(l.stats.copy_downs, 1);
        let t = clock.load(Ordering::Relaxed);
        put_space_req(&mut b, 7, "bank:main");
        l.poll();
        let (st, body, headers) = resp(&b.take(), 7).expect("the write is answered in the same turn");
        assert!(st == 201 || st == 200, "{st} {body}");
        assert_eq!(durability(&headers), Some("node"), "{headers:?}");
        assert_eq!((copy.chain_head().0, copy.acked()), (1, 0), "on the node, not on the copy");
        // The read shows that unconfirmed write: it does not wait either.
        read_req(&mut b, 8);
        l.poll();
        let (st, _, headers) = resp(&b.take(), 8).expect("the read is answered in the same turn");
        assert_eq!(st, 200);
        assert_eq!(durability(&headers), Some("node"), "{headers:?}");
        assert_eq!(since(&clock, t), 0, "no turn waited");
        assert_eq!((l.stats.copy_waits, l.stats.copy_unheld, l.stats.copy_unavailable), (0, 2, 0));
    }

    /// Silent keeper: the tunnel is open but the keeper says nothing (segments vanish). The first answer
    /// waits the copy's timeout once; after it the keeper is known away and the next ones do not.
    #[test]
    fn degrade_a_silent_keeper_costs_one_timeout_not_one_per_request() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, _copy) = copy_loop(Arc::new(MemSink::new()), false, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.dead = true;
        session(&mut gw, &mut b, &mut l, 1);
        let t = clock.load(Ordering::Relaxed);
        put_space_req(&mut b, 7, "bank:main");
        // A second request comes while the first waits: it goes out with it, not a timeout later.
        l.poll();
        read_req(&mut b, 8);
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some() && resp(g, 8).is_some());
        let waited = since(&clock, t);
        assert!((500..600).contains(&waited), "one timeout (500 ms), not two: {waited}");
        assert_eq!(durability(&resp(&got, 7).unwrap().2), Some("node"));
        assert_eq!(durability(&resp(&got, 8).unwrap().2), Some("node"));
        assert!(l.copy_down());
        assert_eq!(l.stats.copy_waits, 2);
        let t = clock.load(Ordering::Relaxed);
        put_space_req(&mut b, 9, "bank:other");
        read_req(&mut b, 10);
        l.poll();
        let got = b.take();
        assert_eq!(durability(&resp(&got, 9).expect("at once").2), Some("node"));
        assert_eq!(durability(&resp(&got, 10).expect("at once").2), Some("node"));
        assert_eq!(since(&clock, t), 0);
        assert_eq!((l.stats.copy_waits, l.stats.copy_unheld, l.stats.copy_downs), (2, 2, 1));
    }

    /// Keeper recovery: the keeper comes back. While it is caught up (the writes made while it was away
    /// stream from the window) answers still do not wait; once it confirmed them, a write waits
    /// for its ACK again and says `node+copy`.
    #[test]
    fn degrade_waits_for_the_copy_again_once_the_keeper_is_back_and_caught_up() {
        let dir = tmp("back");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(Arc::new(MemSink::new()), false, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        gw.refuse = true;
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| l.copy_down());
        for (id, sp) in [(7, "a:main"), (8, "b:main"), (9, "c:main")] {
            put_space_req(&mut b, id, sp);
            l.poll();
            assert_eq!(durability(&resp(&b.take(), id).expect("at once").2), Some("node"));
        }
        assert_eq!(k.lsn(), 0);
        gw.refuse = false;
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| !l.copy_down());
        assert_eq!(k.lsn(), 3, "caught up before answers wait again");
        assert_eq!((l.stats.copy_downs, l.stats.copy_ups), (1, 1));
        put_space_req(&mut b, 10, "d:main");
        l.poll();
        let early = b.take();
        assert!(resp(&early, 10).is_none(), "the write waits for the keeper's ACK again");
        assert_eq!(l.stats.copy_waits, 1);
        gw.shuttle(&mut b, early); // its batch, on to the keeper
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 10).is_some());
        assert_eq!(durability(&resp(&got, 10).unwrap().2), Some("node+copy"));
        assert_eq!(k.lsn(), copy.chain_head().0);
        assert_eq!(l.stats.copy_unheld, 3);
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Flapping tunnel: the tunnel flaps. A write held for the ACK goes out when the tunnel closes, not at
    /// the deadline; while it is away writes go at once; back and caught up, they wait again —
    /// three times over, and no answer ever waits the copy's timeout.
    #[test]
    fn degrade_a_flapping_tunnel_costs_no_timeouts() {
        let dir = tmp("flap");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(Arc::new(MemSink::new()), false, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        let mut id = 100;
        for cycle in 0..3 {
            put_space_req(&mut b, id, &format!("held{cycle}:main"));
            l.poll();
            assert!(resp(&b.take(), id).is_none(), "cycle {cycle}: held for the ACK");
            let t = clock.load(Ordering::Relaxed);
            gw.cut(&mut b);
            gw.refuse = true;
            let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
            assert!(since(&clock, t) < 50, "cycle {cycle}: out at the close, {} ms", since(&clock, t));
            assert_eq!(durability(&resp(&got, id).unwrap().2), Some("node"));
            assert!(l.copy_down());
            id += 1;
            put_space_req(&mut b, id, &format!("away{cycle}:main"));
            l.poll();
            assert_eq!(durability(&resp(&b.take(), id).expect("at once").2), Some("node"));
            id += 1;
            gw.refuse = false;
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| !l.copy_down());
            let t = clock.load(Ordering::Relaxed);
            put_space_req(&mut b, id, &format!("back{cycle}:main"));
            let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
            assert!(since(&clock, t) < 50, "cycle {cycle}: the ACK, not the timeout");
            assert_eq!(durability(&resp(&got, id).unwrap().2), Some("node+copy"));
            id += 1;
        }
        assert_eq!((l.stats.copy_downs, l.stats.copy_ups, l.stats.copy_unavailable), (3, 3, 0));
        assert_eq!(k.lsn(), copy.chain_head().0, "every write reached the keeper in the end");
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// New data-link session: a new session of the data link is not news of the keeper: known away stays away
    /// (no timeout paid again per session), known there keeps waiting.
    #[test]
    fn degrade_a_new_session_keeps_what_is_known_of_the_keeper() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, _copy) = copy_loop(Arc::new(MemSink::new()), false, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.dead = true;
        session(&mut gw, &mut b, &mut l, 1);
        put_space_req(&mut b, 7, "bank:main");
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        assert!(l.copy_down());
        session(&mut gw, &mut b, &mut l, 2);
        put_space_req(&mut b, 8, "bank:other");
        l.poll();
        assert_eq!(durability(&resp(&b.take(), 8).expect("at once").2), Some("node"));
        assert_eq!(l.stats.copy_downs, 1);
    }

    /// `strict` with the keeper unreachable: a write is refused at once, before it is
    /// made (`503 copy_unavailable`, `Retry-After: 1`, not in the journal); a read of what the
    /// keeper has confirmed is answered (`node+copy`); nothing waits the timeout.
    #[test]
    fn strict_with_the_keeper_unreachable_refuses_writes_at_once_before_they_are_made() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(Arc::new(MemSink::new()), true, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.refuse = true;
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| l.copy_down());
        let t = clock.load(Ordering::Relaxed);
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            l.poll();
            let (st, body, headers) = resp(&b.take(), id).expect("refused in the same turn");
            assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
            assert!(headers.contains(&("retry-after".into(), "1".into())));
            assert!(body["message"].as_str().unwrap().contains("away") && body["message"].as_str().unwrap().contains("nothing was written"), "{body}");
        }
        assert_eq!(copy.chain_head().0, 0, "nothing reached the journal");
        // Not a write (the session's ceiling registry), resting on nothing unconfirmed: answered.
        b.req(9, head("PUT", "/internal/apps/7/shop", &[("content-type", "application/json")]), json!({"space_ticket": "read:a:main"}).to_string().as_bytes());
        l.poll();
        let (st, _, headers) = resp(&b.take(), 9).expect("at once");
        assert_eq!((st, durability(&headers)), (200, Some("node+copy")), "{headers:?}");
        assert_eq!(since(&clock, t), 0);
        assert_eq!((l.stats.copy_unavailable, l.stats.copy_waits), (2, 0));
    }

    /// `strict` with a silent keeper: the first write is held to the timeout and refused
    /// (it is on the node); after it the keeper is known away — the next write is refused at once
    /// before it is made, and a read of the unconfirmed write is refused at once too.
    #[test]
    fn strict_a_silent_keeper_costs_one_timeout_then_refuses_at_once() {
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(Arc::new(MemSink::new()), true, clock.clone());
        let mut gw = Gateway::new("127.0.0.1:9".parse().unwrap(), clock.clone());
        gw.dead = true;
        session(&mut gw, &mut b, &mut l, 1);
        let t = clock.load(Ordering::Relaxed);
        put_space_req(&mut b, 7, "bank:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        let (st, body, _) = resp(&got, 7).unwrap();
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(body["message"].as_str().unwrap().contains("did not confirm"), "{body}");
        assert!(since(&clock, t) >= 500);
        assert!(l.copy_down());
        assert_eq!(copy.chain_head().0, 1, "the first write is on the node");
        let t = clock.load(Ordering::Relaxed);
        put_space_req(&mut b, 8, "bank:other");
        read_req(&mut b, 9);
        l.poll();
        let got = b.take();
        let (st, body, _) = resp(&got, 8).expect("at once");
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(body["message"].as_str().unwrap().contains("nothing was written"), "{body}");
        let (st, body, _) = resp(&got, 9).expect("at once");
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(body["message"].as_str().unwrap().contains("has not confirmed what this answer shows"), "{body}");
        assert_eq!(copy.chain_head().0, 1, "the second write was not made");
        assert_eq!(since(&clock, t), 0);
        assert_eq!((l.stats.copy_waits, l.stats.copy_unavailable, l.stats.copy_unheld), (1, 3, 1));
    }

    /// `strict` with a keeper whose ACK is late, as under the 4 writers of servecheck's
    /// KV query step on TCG (run 103 of 11.11): the write past the timeout is refused (it is on the
    /// node), the writes after it are refused at once while the keeper is away — and once it is
    /// back on the same data session and caught up, writes are taken again (`node+copy`), the
    /// refused one's batch on the keeper too. A client that retries `503 copy_unavailable` gets
    /// through; strict does not stay shut.
    #[test]
    fn strict_a_late_ack_refuses_until_the_keeper_caught_up_then_writes_are_taken_again() {
        let dir = tmp("late");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(Arc::new(MemSink::new()), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        put_space_req(&mut b, 7, "a:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 7).is_some());
        assert_eq!(durability(&resp(&got, 7).unwrap().2), Some("node+copy"));
        // The keeper falls behind: its segments do not get through in the copy's timeout.
        gw.dead = true;
        put_space_req(&mut b, 8, "b:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 8).is_some());
        let (st, body, headers) = resp(&got, 8).unwrap();
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(headers.contains(&("retry-after".into(), "1".into())));
        assert!(l.copy_down());
        assert_eq!(copy.chain_head().0, 2, "the late write is on the node");
        // the console: one line — declared away, why, with its lsns
        let notes = l.take_copy_notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        // (here the keeper's end closes on its read timeout before the copy's: the tunnel closed;
        // a late ACK on an open tunnel is `strict_refuses_at_the_deadline_while_the_keeper_is_away`)
        assert!(notes[0].starts_with("copy: the keeper is away: ") && notes[0].contains("keeper at lsn 1, ours 2") && notes[0].contains("503 copy_unavailable"), "{}", notes[0]);
        put_space_req(&mut b, 9, "c:main");
        l.poll();
        let (st, body, _) = resp(&b.take(), 9).expect("refused at once");
        assert_eq!((st, body["error"].as_str()), (503, Some("copy_unavailable")), "{body}");
        assert!(body["message"].as_str().unwrap().contains("nothing was written"), "{body}");
        // It comes back on the same data session (the engine's tunnel again) and catches up.
        gw.dead = false;
        gw.cut(&mut b);
        gw.run_until(&mut b, &mut l, Duration::from_secs(10), |l, _| !l.copy_down());
        assert_eq!(k.lsn(), 2, "the refused write's batch reached the keeper in the catch-up");
        // … and one when it is back: at which lsn, how long away, refused meanwhile (the late write and the next)
        let notes = l.take_copy_notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("copy: the keeper is back and caught up at lsn 2 (ours 2) after ") && notes[0].contains("ms away") && notes[0].contains("meanwhile 2 refused"), "{}", notes[0]);
        // The client's retry of the refused write, and a new one: taken, confirmed by the keeper.
        put_space_req(&mut b, 10, "c:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 10).is_some());
        let (st, body, headers) = resp(&got, 10).unwrap();
        assert!(st == 201 || st == 200, "{st} {body}");
        assert_eq!(durability(&headers), Some("node+copy"), "{headers:?}");
        assert_eq!(k.lsn(), copy.chain_head().0);
        assert_eq!((l.stats.copy_downs, l.stats.copy_ups, l.stats.copy_unavailable), (1, 1, 2));
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `may_write`: what strict refuses before the store while the keeper is away.
    #[test]
    fn may_write_tells_reads_from_writes() {
        let h = |m: &str, p: &str| head(m, p, &[]).to_string().into_bytes();
        let call = |c: &spark_proto::HostCall| spark_proto::head_to_bytes(c);
        assert!(!may_write(&h("GET", "/internal/kv"), b""));
        assert!(!may_write(&h("PUT", "/internal/apps/7/shop"), b""));
        assert!(!may_write(&h("POST", "/internal/space/bank:main/query"), b""));
        assert!(!may_write(&h("POST", "/v1/spaces/bank:main/query"), b""));
        assert!(may_write(&h("POST", "/internal/space/bank:main/op"), b""));
        assert!(may_write(&h("PUT", "/v1/spaces/bank:main"), b""));
        assert!(may_write(&h("PUT", "/internal/kv/shop/k"), b""));
        let get = spark_proto::HostCall::KvGet { ns: b"n".to_vec(), key: b"k".to_vec() };
        let put = spark_proto::HostCall::KvPut { ns: b"n".to_vec(), key: b"k".to_vec(), value: b"v".to_vec(), opts: Vec::new() };
        assert!(!may_write(&h("POST", crate::kv::KV_CALL_PATH), &call(&get)));
        assert!(may_write(&h("POST", crate::kv::KV_CALL_PATH), &call(&put)));
        assert!(may_write(&h("POST", crate::kv::KV_CALL_PATH), b"not postcard"));
        assert!(may_write(b"not json", b""));
    }

    /// Journal catch-up: the keeper stays a few batches behind (the node wrote while
    /// it was unreachable), then the node restarts — its window starts empty at the chain head.
    /// The keeper is caught up from the node's journal, batch by batch: no re-seed, its history
    /// goes on.
    #[test]
    fn a_keeper_behind_after_a_restart_is_caught_up_from_the_journal() {
        let dir = tmp("catchup");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new().with_reads());
        let (mut b, mut l, _copy) = copy_loop(sink.clone(), false, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        assert_eq!(k.lsn(), 2);
        // The keeper becomes unreachable; two more writes (degrade: answered with node durability).
        gw.dead = true;
        gw.cut(&mut b);
        for (id, sp) in [(9, "c:main"), (10, "d:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        assert_eq!(k.lsn(), 2);
        drop(l);
        // The node restarts over its durable journal.
        let sink2 = Arc::new(sink.restarted());
        let (mut b2, mut l2, copy2) = copy_loop(sink2.clone(), false, clock.clone());
        assert_eq!(copy2.chain_head().0, 4);
        let mut gw2 = Gateway::new(k.addr, clock.clone());
        session(&mut gw2, &mut b2, &mut l2, 2);
        gw2.run_until(&mut b2, &mut l2, Duration::from_secs(5), |l, _| synced(l) && l.copy().unwrap().acked() == 4);
        assert_eq!(copy2.with_engine(|e| e.seeds()), Some(0), "caught up, not re-seeded");
        assert_eq!((l2.stats.repl_anchors, l2.stats.repl_anchor_none, l2.stats.repl_reads, l2.stats.repl_read_misses), (1, 0, 2, 0));
        assert_eq!(k.server.state(STREAM).unwrap(), copy2.chain_head());
        put_space_req(&mut b2, 11, "e:main");
        gw2.run_until(&mut b2, &mut l2, Duration::from_secs(5), |_, g| resp(g, 11).is_some());
        assert_eq!(k.lsn(), 5);
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Forged head stamp: a restart that took its chain head from a forged head stamp (the journal's CRCs
    /// cannot tell — it was written so) is never a silent other chain: a keeper at the node's
    /// position refuses it at STATE, one behind it at the end of the catch-up (the journal folded
    /// onto the anchor misses the head) — the copy fails, the keeper keeps what it had.
    fn forged_stamp_restart(name: &str, keeper_behind: bool) {
        let dir = tmp(name);
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new().with_reads());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), false, clock.clone());
        copy.stamp_every(1); // a stamp on every batch after the first
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        if keeper_behind {
            gw.dead = true;
            gw.cut(&mut b);
        }
        for (id, sp) in [(9, "c:main"), (10, "d:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, g| resp(g, id).is_some() && (keeper_behind || l.copy().unwrap().acked() == id - 6));
        }
        let truth = copy.chain_head();
        assert_eq!(truth.0, 4);
        let kept = k.server.state(STREAM).unwrap();
        assert_eq!(kept.0, if keeper_behind { 2 } else { 4 });
        drop(l);
        // the last stamp (on batch 4: the head at 3) is forged
        assert!(crate::repl::split_stamp(&sink.batches()[3]).0.is_some());
        sink.tamper(4, |b| b[30] ^= 0x40);
        let sink2 = Arc::new(sink.restarted());
        let (mut b2, mut l2, copy2) = copy_loop(sink2.clone(), false, clock.clone());
        assert_eq!(copy2.chain_head().0, 4);
        assert_ne!(copy2.chain_head().1, truth.1, "the forged head was taken");
        let mut gw2 = Gateway::new(k.addr, clock.clone());
        session(&mut gw2, &mut b2, &mut l2, 2);
        gw2.run_until(&mut b2, &mut l2, Duration::from_secs(5), |l, _| matches!(l.copy().and_then(|c| c.status()), Some(Status::Failed(_))));
        let why = copy2.failed().unwrap();
        assert!(why.contains("fork"), "{why}");
        assert_eq!(k.server.state(STREAM).unwrap(), kept, "the keeper kept its chain");
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_forged_head_stamp_is_refused_by_a_keeper_at_the_nodes_position() {
        forged_stamp_restart("forged-at", false);
    }

    #[test]
    fn a_forged_head_stamp_is_refused_by_a_keeper_caught_up_from_the_journal() {
        forged_stamp_restart("forged-behind", true);
    }

    /// A keeper that lost its copy while the journal still holds every batch: caught up from
    /// batch 1 (the re-seed path when it does not: `a_keeper_that_lost_its_copy_is_reseeded_*`).
    #[test]
    fn a_new_keeper_is_caught_up_while_the_journal_reaches_back() {
        let dir = tmp("catchup-new");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new().with_reads());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let dir2 = tmp("catchup-new2");
        let k2 = Keeper::start(&dir2);
        gw.addr = k2.addr;
        gw.cut(&mut b);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l) && l.copy().unwrap().acked() == 2);
        assert_eq!(copy.with_engine(|e| e.seeds()), Some(0), "caught up from batch 1, not re-seeded");
        assert_eq!(k2.server.state(STREAM).unwrap(), copy.chain_head());
        k2.stop();
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_keeper_that_lost_its_copy_is_reseeded_from_the_view() {
        assert_eq!(reseed(Arc::new(MemSink::new()), "reseed"), (0, 0), "the seed was held whole");
    }

    /// The same over a sink that takes checkpoints streamed (the node's LinkSink does): the seed
    /// is collected as the checkpoint streams, the engine seals it piece by piece.
    #[test]
    fn a_keeper_is_reseeded_from_a_streamed_checkpoint() {
        assert_eq!(reseed(Arc::new(MemSink::streamed(0)), "reseed-streamed"), (0, 0), "the seed was held whole");
    }

    /// Review 11.11, HIGH-1 (d): over a journal that reads its snapshots back (the node's) the
    /// seed is not held — hashed as the checkpoint streams, then read from the journal piece by
    /// piece (40 bytes here: many pieces) as the tunnel takes them.
    #[test]
    fn a_keeper_is_reseeded_from_the_journal_piece_by_piece() {
        let sink = Arc::new(MemSink::streamed(0).with_snapshot_pieces(40));
        let (pieces, restarts) = reseed(sink.clone(), "reseed-journal");
        assert!(pieces > 16 && restarts == 0, "{pieces} pieces, {restarts} restarts");
        assert_eq!(sink.snapshot_pieces_read(), pieces);
    }

    /// The seed's checkpoint is gone from the journal half way (two newer ones replaced it): the
    /// seed starts over from a checkpoint made then; the copy is not given up.
    #[test]
    fn a_seed_whose_checkpoint_is_gone_starts_over() {
        let dir = tmp("seed-gone");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::streamed(0).with_snapshot_pieces(40));
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let dir2 = tmp("seed-gone2");
        let k2 = Keeper::start(&dir2);
        gw.addr = k2.addr;
        // three pieces go, then the journal has lost that checkpoint
        sink.lose_snapshot_read_after(3);
        gw.cut(&mut b);
        let c2 = clock.clone();
        gw.run_until(&mut b, &mut l, Duration::from_secs(10), |l, _| {
            c2.fetch_add(20, Ordering::Relaxed);
            synced(l) && l.copy().unwrap().acked() == 2
        });
        assert_eq!((l.stats.seed_restarts, l.stats.seeds_begun), (1, 2));
        assert!(l.stats.seed_pieces > 3 + 16, "{} pieces", l.stats.seed_pieces);
        assert_eq!(copy.failed(), None);
        assert_eq!(sink.checkpoints(), 2, "a second checkpoint for the seed that started over");
        assert_eq!(copy.with_engine(|e| e.seeds()), Some(1), "one seed reached the keeper");
        assert_eq!(k2.server.state(STREAM).unwrap(), copy.chain_head());
        put_space_req(&mut b, 9, "c:main");
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 9).is_some());
        assert_eq!(k2.lsn(), 3);
        k2.stop();
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// M6b (docs/M6.md): to a keeper that takes marks the guardian describes each checkpoint of
    /// its journal — the view's length and SHA-256, hashed as the checkpoint streams to the disk.
    /// The keeper builds the view from its copy, finds it the same and cuts the copy there: the
    /// copy is the view and the batches since, however long the node runs. Nothing is asked of the
    /// requests: they are answered as before.
    #[test]
    fn checkpoints_are_marked_and_the_keeper_cuts_its_copy_to_them() {
        let dir = tmp("marks");
        let k = Keeper::start_with(&dir, |cfg| {
            cfg.marks = true;
            cfg.marks_min_bytes = 0;
            cfg.history = Some(recv::HistoryConfig::local());
        });
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::streamed(3)); // a checkpoint every three batches
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        assert_eq!(copy.with_engine(|e| e.takes_marks()), Some(true));
        for i in 0..8u64 {
            put_space_req(&mut b, 10 + i, &format!("s{i}:main"));
            let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 10 + i).is_some());
            assert_eq!(resp(&got, 10 + i).unwrap().0 / 100, 2);
        }
        assert_eq!((sink.checkpoints(), k.lsn()), (2, 8));
        // The keeper works on marks behind the stream (of several waiting, on the newest): in the
        // end its copy starts at the newest checkpoint.
        let sdir = dir.join(STREAM);
        let seeded_at = {
            let sdir = sdir.clone();
            move || uno_repl::copy::segments(&sdir).and_then(|f| uno_repl::copy::seed_head_in(&f)).ok().flatten().map(|s| s.lsn)
        };
        let at = seeded_at.clone();
        gw.run_until(&mut b, &mut l, Duration::from_secs(10), move |_, _| at() == Some(6));
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        assert_eq!(l.stats.marks, 2, "a mark per checkpoint");
        assert_eq!((copy.with_engine(|e| e.marks()), n(&k.server.marks)), (Some(2), 2));
        assert_eq!((n(&k.server.marks_differ), n(&k.server.refused), n(&k.server.seeded)), (0, 0, 0), "the view the keeper builds is the node's");
        assert!(n(&k.server.marks_same) >= 1 && n(&k.server.trims) >= 1);
        // The copy: the node's view as of that checkpoint, signed by the node, and the batches since.
        let scan = uno_repl::copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
        assert_eq!((scan.seed.map(|x| x.0), scan.last, scan.records, scan.cut.clone()), (Some(6), 8, 2, None));
        assert_eq!(k.server.state(STREAM).unwrap(), copy.chain_head());
        assert_eq!((copy.failed(), l.stats.seeds_begun), (None, 0));
        // And on: the next checkpoint is marked against the cut copy.
        put_space_req(&mut b, 30, "t:main");
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 30).is_some());
        let at = seeded_at.clone();
        gw.run_until(&mut b, &mut l, Duration::from_secs(10), move |_, _| at() == Some(9));
        assert_eq!((sink.checkpoints(), l.stats.marks, n(&k.server.marks_differ)), (3, 3, 0));
        let scan = uno_repl::copy::verify(&sdir, STREAM, &node_key().public()).unwrap();
        assert_eq!((scan.seed.map(|x| x.0), scan.last, scan.records, scan.cut.clone()), (Some(9), 9, 0, None));
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A keeper that does not take marks (any keeper before M6b; one started without `--marks`):
    /// the guardian hashes nothing at a checkpoint and sends nothing new.
    #[test]
    fn no_mark_is_made_for_a_keeper_that_takes_none() {
        let dir = tmp("no-marks");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::streamed(2));
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for i in 0..5u64 {
            put_space_req(&mut b, 10 + i, &format!("s{i}:main"));
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 10 + i).is_some());
        }
        for _ in 0..50 {
            l.poll();
        }
        assert_eq!((sink.checkpoints(), k.lsn()), (2, 5));
        assert_eq!((l.stats.marks, copy.take_mark(), copy.with_engine(|e| e.marks())), (0, None, Some(0)));
        assert_eq!((k.server.marks.load(Ordering::Relaxed), k.server.refused.load(Ordering::Relaxed), copy.with_engine(|e| e.connects())), (0, 0, Some(1)));
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Returns the pieces of the seed read back from the journal and its restarts.
    fn reseed(sink: Arc<MemSink>, name: &str) -> (u64, u64) {
        let dir = tmp(name);
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        assert_eq!(k.lsn(), 2);
        // The keeper loses its disk: a new, empty keeper takes its place.
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let dir2 = tmp(&format!("{name}2"));
        let k2 = Keeper::start(&dir2);
        gw.addr = k2.addr;
        gw.cut(&mut b);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l) && l.copy().unwrap().acked() == 2);
        assert_eq!(copy.with_engine(|e| e.seeds()), Some(1), "re-seeded with the view as of now");
        assert_eq!(sink.checkpoints(), 1, "the seed came from a checkpoint made for it");
        assert_eq!(k2.lsn(), 2);
        assert_eq!(k2.server.state(STREAM).unwrap().1, copy.chain_head().1);
        put_space_req(&mut b, 9, "c:main");
        let got = gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, 9).is_some());
        assert_eq!(resp(&got, 9).unwrap().0 / 100, 2);
        assert_eq!(k2.lsn(), 3);
        k2.stop();
        let _ = std::fs::remove_dir_all(&dir2);
        (l.stats.seed_pieces, l.stats.seed_restarts)
    }

    /// Review 11.11, LOW-5: a checkpoint for a seed that fails for a while (no room yet) puts the
    /// seed off, with a backoff; the copy is not given up, and the keeper is seeded once it goes.
    #[test]
    fn a_seed_whose_checkpoint_fails_is_tried_again() {
        let dir = tmp("seed-retry");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let dir2 = tmp("seed-retry2");
        let k2 = Keeper::start(&dir2);
        gw.addr = k2.addr;
        sink.refuse_checkpoints(2);
        gw.cut(&mut b);
        // the clock moves 50 ms a turn: past two backoffs (1 s, 2 s)
        let c2 = clock.clone();
        gw.run_until(&mut b, &mut l, Duration::from_secs(10), |l, _| {
            c2.fetch_add(49, Ordering::Relaxed);
            synced(l) && l.copy().unwrap().acked() == 2
        });
        assert_eq!(l.stats.seed_retries, 2);
        assert_eq!(copy.failed(), None);
        assert_eq!(copy.with_engine(|e| e.seeds()), Some(1));
        assert_eq!(k2.server.state(STREAM).unwrap(), copy.chain_head());
        k2.stop();
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// Review 11.11, MEDIUM-4: a batch reaches the engine (and so the keeper) only once the
    /// journal has it on the disk — a crash before the flush takes it from both.
    #[test]
    fn the_engine_gets_a_batch_once_it_is_on_the_disk() {
        let copy = Copy::new(copy_config(true));
        let sink = Arc::new(MemSink::new());
        let rs = ReplSink::new(sink.clone(), copy.clone());
        copy.start().unwrap();
        assert_eq!(rs.append(b"one").unwrap(), 1);
        assert_eq!((copy.last(), rs.held()), (0, 1), "appended, not durable: not sent");
        rs.flush(1).unwrap();
        assert_eq!((copy.last(), rs.held()), (1, 0));
        // two appended, one flushed
        rs.append(b"two").unwrap();
        rs.append(b"three").unwrap();
        rs.flush(2).unwrap();
        assert_eq!((copy.last(), rs.held()), (2, 1));
        // a checkpoint has everything up to it on the disk
        rs.checkpoint(b"view", 3).unwrap();
        assert_eq!((copy.last(), rs.held()), (3, 0));
        // a crash before the flush: the batch is gone from the journal, and the keeper never had it
        rs.append(b"four").unwrap();
        assert_eq!(copy.last(), 3);
        assert_eq!(sink.restarted().batches().len(), 3);
    }

    /// Review 11.11, MEDIUM-2: a disk checkpointed with a copy boots without one (the header is
    /// dropped), and a disk whose checkpoint has no header boots with a copy: a new chain begins
    /// at its end, is checkpointed at once, and the keeper is re-seeded onto it.
    #[test]
    fn a_disk_boots_whether_its_checkpoint_has_the_copys_head_or_not() {
        use crate::repl::{HEAD_MAGIC, Unheaded, new_chain_head};
        let dir = tmp("new-chain");
        let k = Keeper::start(&dir);
        let clock = Arc::new(AtomicU64::new(1_000));
        let sink = Arc::new(MemSink::new());
        let (mut b, mut l, copy) = copy_loop(sink.clone(), true, clock.clone());
        assert!(!copy.new_chain(), "a blank journal: the chain from the genesis");
        let mut gw = Gateway::new(k.addr, clock.clone());
        session(&mut gw, &mut b, &mut l, 1);
        gw.run_until(&mut b, &mut l, Duration::from_secs(5), |l, _| synced(l));
        for (id, sp) in [(7, "a:main"), (8, "b:main")] {
            put_space_req(&mut b, id, sp);
            gw.run_until(&mut b, &mut l, Duration::from_secs(5), |_, g| resp(g, id).is_some());
        }
        l.service.guardian.store.checkpoint().unwrap();
        assert_eq!(&sink.snapshot().unwrap().unwrap().1[..8], HEAD_MAGIC);
        let old_head = copy.chain_head();
        drop(l);

        // The copy is switched off: the node boots on the same disk and goes on.
        let plain = Arc::new(sink.restarted());
        let (store, _) = MemStore::with_sink(Unheaded(plain.clone())).expect("a headed checkpoint boots without the copy");
        let g = Guardian::new(store, NoRunner, NoRunner, Ticking(clock.clone()), vp(), Config::default());
        assert!(!g.store.scan("s/b:main/").unwrap().is_empty(), "the view is whole");
        let auth = format!("Bearer {}", vt(1, "ops", "c:main", "admin"));
        let def = json!({ "policy": "", "tables": { "accounts": { "columns": { "balance": "int" } } }, "owner": 7 });
        let r = Request { method: "PUT".into(), path: "/v1/spaces/c:main".into(), query: String::new(), headers: vec![("authorization".into(), auth), ("content-type".into(), "application/json".into())], body: def.to_string().into_bytes() };
        assert_eq!(g.handle(&r).status, 200);
        g.store.checkpoint().unwrap();
        assert_ne!(&plain.snapshot().unwrap().unwrap().1[..8], HEAD_MAGIC, "without the copy, a plain checkpoint");
        drop(g);

        // The copy is switched on again: a new chain at the journal's end, kept by a checkpoint.
        let sink3 = Arc::new(plain.restarted());
        let (mut b3, mut l3, copy3) = copy_loop(sink3.clone(), true, clock.clone());
        assert!(copy3.new_chain());
        assert_eq!(copy3.chain_head(), (3, new_chain_head(3)));
        assert_ne!(copy3.chain_head().1, old_head.1);
        l3.service.guardian.store.checkpoint().unwrap();
        assert_eq!(&sink3.snapshot().unwrap().unwrap().1[..8], HEAD_MAGIC);
        // The keeper (at 2 of the old chain) is re-seeded onto the new one, and follows it.
        let mut gw3 = Gateway::new(k.addr, clock.clone());
        session(&mut gw3, &mut b3, &mut l3, 2);
        gw3.run_until(&mut b3, &mut l3, Duration::from_secs(5), |l, _| synced(l) && l.copy().unwrap().acked() == 3);
        assert_eq!(copy3.with_engine(|e| e.seeds()), Some(1));
        assert_eq!(k.server.state(STREAM).unwrap(), copy3.chain_head());
        put_space_req(&mut b3, 9, "d:main");
        let got = gw3.run_until(&mut b3, &mut l3, Duration::from_secs(5), |_, g| resp(g, 9).is_some());
        assert_eq!(resp(&got, 9).unwrap().0 / 100, 2);
        assert_eq!(k.lsn(), 4);
        let head4 = copy3.chain_head();
        drop(l3);
        // A restart: the chain is known from the checkpoint, nothing new begins.
        let (_b4, _l4, copy4) = copy_loop(Arc::new(sink3.restarted()), true, clock.clone());
        assert!(!copy4.new_chain());
        assert_eq!(copy4.chain_head(), head4);
        k.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The manager's side of the guardian's rings (`port.rs`): it reads `gm_in`, writes `gm_out`.
struct Manager {
    _to_g: Region,
    _from_g: Region,
    w: Writer,
    r: Reader,
}

impl Manager {
    fn with<L>(mk: impl FnOnce(*mut u8, *mut u8) -> L) -> (Manager, L) {
        let mut to_g = Region::new();
        let mut from_g = Region::new();
        let (w, r) = unsafe { (Writer::new(to_g.base(), CAP), Reader::new(from_g.base(), CAP)) };
        let l = mk(to_g.base(), from_g.base());
        (Manager { _to_g: to_g, _from_g: from_g, w, r }, l)
    }
    /// What the guardian put on its ring: `(header, the cell's message of a K_OP_RUN or the raw payload)`.
    fn take(&mut self) -> Vec<(MsgHdr, Result<spark_proto::cell::CellIn, Vec<u8>>)> {
        let mut out = Vec::new();
        while let Ok(Some(h)) = self.r.peek() {
            let mut p = vec![0u8; h.len as usize];
            assert!(self.r.payload(&h, 0, &mut p));
            assert!(h.valid_for_manager_from_guardian(), "the manager's gate takes it: {h:?}");
            let f = if h.kind == spark_bmsg::K_OP_RUN { Ok(spark_proto::head_from_bytes(&p).expect("a CellIn the guardian encoded")) } else { Err(p) };
            out.push((h, f));
            self.r.consume(&h);
        }
        out
    }
    fn frame(&mut self, inv: u64, f: &Frame) {
        let bytes = spark_proto::encode(inv, f);
        let mut h = MsgHdr::new(K_FRAME, bytes.len());
        h.inv = inv;
        assert_eq!(self.w.put(&h, &[&bytes]), Ok(true));
    }
    /// A cell's end: `Response` (if any) + `Error` (if any) + `Done`.
    fn done(&mut self, inv: u64, outcome: Outcome, response: Option<(u16, Value)>, error: Option<&str>) {
        if let Some((status, body)) = response {
            self.frame(inv, &Frame::Response { head: json!({"status": status, "headers": []}).to_string().into_bytes(), body: body.to_string().into_bytes() });
        }
        if let Some(e) = error {
            self.frame(inv, &Frame::Error { text: e.as_bytes().to_vec() });
        }
        self.frame(inv, &Frame::Done { outcome, usage: Usage::default() });
    }
}

fn thirty_two() -> [u8; 32] {
    [7; 32]
}

#[test]
fn the_port_carries_jobs_to_the_manager_and_results_back() {
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();
    let admin = format!("Bearer {}", vt(1, "ops", "bank:main", "admin"));
    let auth = format!("Bearer {}", vt(1, "ops", "bank:main", "op"));
    let hs = [("authorization", auth.as_str()), ("content-type", "application/json")];
    let def = json!({
        "policy": "",
        "owner": 1,
        "tables": { "accounts": { "columns": { "balance": "int" } } },
        "ops": { "credit": { "reads": ["accounts/{to}"], "writes": ["accounts/{to}.balance"], "lang": "js",
                             "code": "export function apply({args, rows}) { return {}; }" } }
    });
    b.req(1, head("PUT", "/v1/spaces/bank:main", &[("authorization", &admin), ("content-type", "application/json")]), def.to_string().as_bytes());
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 200);
    let op = "/v1/spaces/bank:main/op";
    b.req(2, head("POST", op, &hs), json!({"op": "insert", "args": {"table": "accounts", "id": "alice", "row": {"balance": 1}}, "id": "i1"}).to_string().as_bytes());
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 200);

    // Nothing to do: the port is quiet.
    assert_eq!(port.pump(&mut l), (false, false));
    assert!(m.take().is_empty());

    // The custom op: the request is parked, the job goes to the manager as an Invoke of OPRUN_DEPLOY.
    b.req(3, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c1"}).to_string().as_bytes());
    l.poll();
    assert!(b.take().is_empty());
    assert_eq!(port.pump(&mut l), (true, false), "the manager has a job to read; the broker nothing");
    let out = m.take();
    assert_eq!(out.len(), 1);
    let (h, f) = &out[0];
    let f = f.as_ref().expect("a cell message");
    assert_eq!((h.kind, h.inv, h.a, h.b, h.c), (spark_bmsg::K_OP_RUN, 1, spark_bmsg::OPRUN_DEPLOY, port::OP_LIMITS.cpu_us, port::OP_LIMITS.wall_us), "job id, the deploy, the budgets in the header");
    let spark_proto::cell::CellIn::Invoke { limits, seed, realtime_ns, env, head: h, body } = f else { panic!("not an Invoke: {f:?}") };
    assert_eq!((limits, *seed, *realtime_ns, env.len()), (&port::OP_LIMITS, [7; 32], 1_700_000_000_000 * 1_000_000, 0), "the guardian's wall clock, in ns");
    let hv: Value = serde_json::from_slice(h).unwrap();
    assert_eq!((hv["method"].as_str(), hv["url"].as_str()), (Some("POST"), Some("https://fnd-oprun.cell/op")));
    let bv: Value = serde_json::from_slice(body).unwrap();
    assert_eq!((bv["lang"].as_str(), bv["input"]["rows"]["accounts/alice"]["balance"].as_u64(), bv["input"]["args"]["to"].as_str(), bv["instructions"].is_null()), (Some("js"), Some(1), Some("alice"), true));
    assert!(bv["code_hash"].as_str().unwrap().starts_with("sha256:") && bv["code"].as_str().unwrap().contains("apply"));
    assert_eq!(port.stats.jobs_out, 1);

    // The cell's answer: Response + Done → the parked request is answered (notify the broker).
    m.done(1, Outcome::Ok, Some((200, json!({"ok": true, "set": {"accounts/alice": {"balance": 5}}}))), None);
    assert_eq!(port.pump(&mut l), (false, true));
    let got = b.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].2.as_ref().unwrap().0, 3);
    assert_eq!(status_of(got[0].2.as_ref().unwrap().1.borrow()).0, 200);
    assert_eq!((port.stats.results, port.stats.late, l.parked_ops()), (1, 0, 0));

    // A cell that trapped: 422 op_failed with the trap's text; the second time, rows changed under
    // the op → the result is dropped and a new job goes out in the same pass.
    b.req(4, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c2"}).to_string().as_bytes());
    l.poll();
    assert_eq!(port.pump(&mut l), (true, false));
    let job = m.take()[0].0.inv;
    m.done(job, Outcome::Trap, None, Some("unreachable at apply"));
    assert_eq!(port.pump(&mut l), (false, true));
    let (st, v) = status_of(b.take()[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["error"].as_str()), (422, Some("op_failed")));
    assert!(v["message"].as_str().unwrap().contains("unreachable at apply"), "{v}");

    b.req(5, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c3"}).to_string().as_bytes());
    l.poll();
    port.pump(&mut l);
    let job = m.take()[0].0.inv;
    b.req(6, head("POST", op, &hs), json!({"op": "update", "args": {"table": "accounts", "id": "alice", "set": {"balance": 9}}, "id": "u1"}).to_string().as_bytes());
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 200);
    m.done(job, Outcome::Ok, Some((200, json!({"ok": true, "set": {"accounts/alice": {"balance": 6}}}))), None);
    assert_eq!(port.pump(&mut l), (true, false), "a new round's job is out; no answer yet");
    let again = m.take();
    assert_eq!(again.len(), 1);
    assert_ne!(again[0].0.inv, job);
    // Late: a result for a job nobody waits for is dropped.
    m.done(job, Outcome::Ok, Some((200, json!({"ok": true}))), None);
    assert_eq!(port.pump(&mut l), (false, false));
    assert_eq!(port.stats.late, 1);
    // The cell system had no cell for it: 503 unavailable (retry with the same id).
    m.done(again[0].0.inv, Outcome::Unavailable, None, None);
    assert_eq!(port.pump(&mut l), (false, true));
    let (st, v) = status_of(b.take()[0].2.as_ref().unwrap().1.borrow());
    assert_eq!((st, v["error"].as_str()), (503, Some("unavailable")));

    // A space call from an app's cell over the local route (6b): the guardian answers it as it would
    // one from the gateway; the result goes back as a CellIn::Result.
    let space_call = |m: &mut Manager, inv: u64, call_id: u64, hd: Value, body: &[u8]| {
        let bytes = spark_proto::encode(inv, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: body.to_vec() });
        let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
        h.inv = inv;
        h.a = call_id;
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
    };
    let result_of = |out: &[(MsgHdr, Result<spark_proto::cell::CellIn, Vec<u8>>)], inv: u64, call_id: u64| -> spark_proto::HostResult {
        assert_eq!((out[0].0.kind, out[0].0.inv, out[0].0.a), (spark_bmsg::K_SPACE_RESULT, inv, call_id));
        let r: spark_proto::cell::CellIn = spark_proto::head_from_bytes(out[0].1.as_ref().err().unwrap()).expect("a CellIn");
        let spark_proto::cell::CellIn::Result { result } = r else { panic!("not a Result: {r:?}") };
        result
    };
    // No vouching headers (the manager did not stamp them): refused, and the refusal is the cell's answer.
    space_call(&mut m, 77, 4, head("GET", "/internal/space/bank:main/head", &[]), b"");
    assert_eq!(port.pump(&mut l), (true, false));
    let r = result_of(&m.take(), 77, 4);
    let Ok(spark_proto::HostReply::Bytes(ans)) = &r else { panic!("{r:?}") };
    let v: Value = serde_json::from_slice(ans).unwrap();
    assert_eq!((v["status"].as_u64(), v["error"].as_str()), (Some(400), Some("bad_request")), "{v}");
    // Vouched by the manager (account, app, the function's ceiling): the head of the space.
    let vouch = vouched(1, "ops", "read:bank:main, op:bank/credit");
    space_call(&mut m, 78, 5, head("GET", "/internal/space/bank:main/head", &self::hv(&vouch)), b"");
    assert_eq!(port.pump(&mut l), (true, false));
    let Ok(spark_proto::HostReply::Bytes(ans)) = result_of(&m.take(), 78, 5) else { panic!("not bytes") };
    let v: Value = serde_json::from_slice(&ans).unwrap();
    assert_eq!(v["pos"].as_u64(), Some(3), "the head of the space so far: {v}");
    // Outside the ceiling: a 403 error object comes back as the answer.
    let narrow = vouched(1, "ops", "read:other:space");
    space_call(&mut m, 79, 6, head("GET", "/internal/space/bank:main/head", &self::hv(&narrow)), b"");
    port.pump(&mut l);
    let Ok(spark_proto::HostReply::Bytes(ans)) = result_of(&m.take(), 79, 6) else { panic!("not bytes") };
    let v: Value = serde_json::from_slice(&ans).unwrap();
    assert_eq!(v["status"].as_u64(), Some(403), "{v}");
    // The node-local route proper: the manager vouches for account and app only; the ceiling is the
    // one the gateway registered for the app this session (PUT /internal/apps/{account}/{app}).
    let manager_vouch: Vec<(String, String)> = vouched(1, "ops", "").into_iter().filter(|(k, _)| k != "x-uno-ceiling").collect();
    space_call(&mut m, 81, 8, head("GET", "/internal/space/bank:main/head", &self::hv(&manager_vouch)), b"");
    port.pump(&mut l);
    let Ok(spark_proto::HostReply::Bytes(ans)) = result_of(&m.take(), 81, 8) else { panic!("not bytes") };
    let v: Value = serde_json::from_slice(&ans).unwrap();
    assert_eq!(v["status"].as_u64(), Some(403), "nothing registered: the empty ceiling allows nothing: {v}");
    b.req(31, head("PUT", "/internal/apps/1/ops", &hs), json!({"space_ticket": "read:bank:main"}).to_string().as_bytes());
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 200);
    space_call(&mut m, 82, 9, head("GET", "/internal/space/bank:main/head", &self::hv(&manager_vouch)), b"");
    port.pump(&mut l);
    let Ok(spark_proto::HostReply::Bytes(ans)) = result_of(&m.take(), 82, 9) else { panic!("not bytes") };
    let v: Value = serde_json::from_slice(&ans).unwrap();
    assert_eq!(v["pos"].as_u64(), Some(3), "with the registered ceiling the head is read: {v}");
    // The registry is the gateway's: over the local route the apps path is not served.
    space_call(&mut m, 83, 10, head("PUT", "/internal/apps/1/ops", &self::hv(&manager_vouch)), json!({"space_ticket": "op:bank/credit"}).to_string().as_bytes());
    port.pump(&mut l);
    let Ok(spark_proto::HostReply::Bytes(ans)) = result_of(&m.take(), 83, 10) else { panic!("not bytes") };
    assert_eq!(serde_json::from_slice::<Value>(&ans).unwrap()["status"].as_u64(), Some(404));
    // DELETE forgets it; a bad ceiling line is refused; a new session starts empty.
    b.req(32, head("DELETE", "/internal/apps/1/ops", &hs), b"");
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).1["had"], Value::Bool(true));
    b.req(33, head("PUT", "/internal/apps/1/ops", &hs), json!({"space_ticket": "mail:send"}).to_string().as_bytes());
    l.poll();
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 400);
    b.req(34, head("PUT", "/internal/apps/1/ops", &hs), json!({"space_ticket": "read:bank:main"}).to_string().as_bytes());
    l.poll();
    b.take();
    assert_eq!(l.service.ceilings.borrow().len(), 1);
    b.session(2);
    l.poll();
    b.take();
    assert_eq!(l.service.ceilings.borrow().len(), 0, "a new session starts with no ceilings");
    // A custom op over the local route parks as a broker request does: its job goes to the
    // manager, and the app's call is answered when the op's cell is (the manager runs it while the
    // app's cell waits).
    space_call(&mut m, 80, 7, head("POST", "/internal/space/bank:main/op", &self::hv(&vouch)), json!({"op": "credit", "args": {"to": "alice"}, "id": "lc1"}).to_string().as_bytes());
    assert_eq!(port.pump(&mut l), (true, false));
    let out = m.take();
    assert_eq!((out.len(), out[0].0.kind, l.parked_ops()), (1, spark_bmsg::K_OP_RUN, 1), "the job goes out, the call waits");
    m.done(out[0].0.inv, Outcome::Ok, Some((200, json!({"ok": true, "set": {"accounts/alice": {"balance": 21}}}))), None);
    assert_eq!(port.pump(&mut l), (true, false), "the answer is the manager's, not the broker's");
    assert!(b.take().is_empty());
    let Ok(spark_proto::HostReply::Bytes(ans)) = result_of(&m.take(), 80, 7) else { panic!("not bytes") };
    let v: Value = serde_json::from_slice(&ans).unwrap();
    assert_eq!(v["ok"], Value::Bool(true), "{v}");
    // The session ends while a local op waits for its cell: the app's call gets Unavailable.
    space_call(&mut m, 84, 11, head("POST", "/internal/space/bank:main/op", &self::hv(&vouch)), json!({"op": "credit", "args": {"to": "alice"}, "id": "lc2"}).to_string().as_bytes());
    port.pump(&mut l);
    assert_eq!(m.take()[0].0.kind, spark_bmsg::K_OP_RUN);
    b.session(3);
    l.poll();
    b.take();
    port.pump(&mut l);
    assert_eq!(result_of(&m.take(), 84, 11), Err(spark_proto::ErrCode::Unavailable));
    assert_eq!((port.stats.space_calls, port.stats.space_unavailable, l.stats.local_calls, l.stats.local_dropped, l.parked_ops()), (8, 1, 8, 1, 0));
    b.req(9, head("POST", op, &hs), json!({"op": "credit", "args": {"to": "alice"}, "id": "c9"}).to_string().as_bytes());
    l.poll();
    assert_eq!(port.pump(&mut l), (true, false));
    let out = m.take();
    assert_eq!((out.len(), out[0].0.kind, l.parked_ops()), (1, spark_bmsg::K_OP_RUN, 1), "the broker's request parks and its job goes out");
    m.done(out[0].0.inv, Outcome::Ok, Some((200, json!({"ok": true, "set": {"accounts/alice": {"balance": 11}}}))), None);
    assert_eq!(port.pump(&mut l), (false, true));
    assert_eq!(status_of(b.take()[0].2.as_ref().unwrap().1.borrow()).0, 200);

    // Junk from the manager is counted and skipped; the port stays.
    assert_eq!(m.w.put(&MsgHdr::new(K_SESSION, 0), &[]), Ok(true));
    assert_eq!(port.pump(&mut l), (false, false));
    assert_eq!((port.stats.bad_msgs, port.broken), (1, false));
}

/// The write path of the data line as the gateway uses it (HW_ACCEPT §6, QEMU stand 30.10): the
/// space's definition goes through `PUT /internal/space/{space}` vouched with `space:create:<kind>`
/// (docs-draft manifest.md «Ticket strings»); without the grant it is refused with the grant named;
/// the definition is a journal batch — the head is there afterwards.
#[test]
fn the_definition_of_a_space_comes_over_the_link_under_space_create() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    assert!(l.poll());
    b.take();
    let def = br#"{"tables":{"accounts":{}},"policy":"","ops":{}}"#;
    let mut narrow = vouched(1, "ops", "read:shop:main");
    narrow.push(("x-uno-now".into(), "1700000000000".into()));
    narrow.push(("content-type".into(), "application/json".into()));
    b.req(21, head("PUT", "/internal/space/shop%3Amain", &self::hv(&narrow)), def);
    let mut wide = vouched(1, "ops", "space:create:shop, read:shop:main");
    wide.push(("x-uno-now".into(), "1700000000000".into()));
    wide.push(("content-type".into(), "application/json".into()));
    b.req(22, head("PUT", "/internal/space/shop%3Amain", &self::hv(&wide)), def);
    b.req(23, head("GET", "/internal/space/shop:main/head", &self::hv(&wide)), b"");
    b.req(24, head("PUT", "/internal/space/bank%3Amain", &self::hv(&wide)), def);
    assert!(l.poll());
    let got = b.take();
    let ans = |i: usize| status_of(got[i].2.as_ref().unwrap().1.borrow());
    let (st, body) = ans(0);
    assert_eq!(st, 403, "{body}");
    assert!(body["message"].as_str().unwrap().contains("space:create:shop"), "{body}");
    let (st, body) = ans(1);
    assert_eq!((st, body["pos"].as_u64()), (200, Some(0)), "{body}");
    let (st, body) = ans(2);
    assert_eq!((st, body["pos"].as_u64()), (200, Some(0)), "{body}");
    let (st, body) = ans(3);
    assert_eq!(st, 403, "another kind: {body}");
}

/// Node KV: env.KV of the node's apps lives in the guardian. A cell's `Kv*` host call over the manager's
/// ring (`/internal/kv-call`, the request from the edge) and the gateway's `/internal/kv/...` over
/// the data link read and write the same keys; another account sees none of them.
#[test]
fn a_cells_kv_calls_and_the_gateways_kv_share_the_nodes_keys() {
    use spark_proto::{ErrCode, HostCall, HostReply, HostResult};
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    let mut n = 100u64;
    // The manager: account and app from the manifest, the gateway's clock carried by the edge policy.
    let mut kv = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, account: u64, call: HostCall| -> HostResult {
        n += 1;
        let (acc, now) = (account.to_string(), "1700000000000".to_string());
        let hd = head("POST", kv::KV_CALL_PATH, &[("x-uno-account", &acc), ("x-uno-app", "shop"), ("x-uno-invocation", "9"), ("x-uno-now", &now)]);
        let bytes = spark_proto::encode(n, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: spark_proto::head_to_bytes(&call) });
        let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n, 1);
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        port.pump(l);
        let out = m.take();
        assert_eq!((out.len(), out[0].0.kind, out[0].0.inv), (1, spark_bmsg::K_SPACE_RESULT, n));
        let Some(spark_proto::cell::CellIn::Result { result }) = spark_proto::head_from_bytes(out[0].1.as_ref().err().unwrap()) else { panic!("not a Result") };
        result
    };
    let ns = || b"default".to_vec();
    let put = |key: &str, v: &str, opts: &str| HostCall::KvPut { ns: ns(), key: key.into(), value: v.into(), opts: opts.into() };
    let get = |key: &str| HostCall::KvGet { ns: ns(), key: key.into() };

    // The first write creates the namespace; the version is the journal position.
    let Ok(HostReply::Int(v1)) = kv(&mut m, &mut port, &mut l, 7, put("greeting", "hi", "")) else { panic!() };
    assert!(v1 > 0);
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, get("greeting")), Ok(HostReply::Bytes(b"hi".to_vec())));
    // CAS: a stale version is a conflict, the current one writes; 0 = only if absent.
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, put("greeting", "x", &format!("{{\"if_version\":{}}}", v1 + 50))), Err(ErrCode::Conflict));
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, put("greeting", "x", r#"{"if_version":0}"#)), Err(ErrCode::Conflict));
    let Ok(HostReply::Int(v2)) = kv(&mut m, &mut port, &mut l, 7, put("greeting", "hello", &format!("{{\"if_version\":{v1}}}"))) else { panic!() };
    assert!(v2 > v1);
    // TTL from 60 s; incr; list as the gateway answers it.
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, put("t", "1", r#"{"ttl":5}"#)), Err(ErrCode::BadArg));
    assert!(matches!(kv(&mut m, &mut port, &mut l, 7, put("t", "1", r#"{"ttl":120}"#)), Ok(HostReply::Int(_))));
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, HostCall::KvIncr { ns: ns(), key: b"n".to_vec(), delta: 3 }), Ok(HostReply::Int(3)));
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, HostCall::KvIncr { ns: ns(), key: b"n".to_vec(), delta: -1 }), Ok(HostReply::Int(2)));
    let Ok(HostReply::Bytes(list)) = kv(&mut m, &mut port, &mut l, 7, HostCall::KvList { ns: ns(), opts: br#"{"prefix":"","limit":2}"#.to_vec() }) else { panic!() };
    let list: Value = serde_json::from_slice(&list).unwrap();
    assert_eq!((list["keys"][0]["key"].as_str(), list["keys"][1]["key"].as_str(), list["cursor"].is_string()), (Some("greeting"), Some("n"), true), "{list}");
    let Ok(HostReply::Bytes(list)) = kv(&mut m, &mut port, &mut l, 7, HostCall::KvList { ns: ns(), opts: json!({"cursor": list["cursor"]}).to_string().into_bytes() }) else { panic!() };
    let list: Value = serde_json::from_slice(&list).unwrap();
    assert_eq!((list["keys"][0]["key"].as_str(), list["keys"][0]["expires_at"].as_u64()), (Some("t"), Some(1_700_000_000 + 120)), "{list}");
    // Another account: none of it; another namespace than the app's binding: refused.
    assert_eq!(kv(&mut m, &mut port, &mut l, 8, get("greeting")), Err(ErrCode::NotFound));
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, HostCall::KvGet { ns: b"other".to_vec(), key: b"greeting".to_vec() }), Err(ErrCode::Denied));
    // Not a KV call, or not vouched: refused.
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, HostCall::EnvGet { name: b"X".to_vec() }), Err(ErrCode::BadArg));
    assert_eq!(kv(&mut m, &mut port, &mut l, 0, get("greeting")), Err(ErrCode::Denied));
    // A value over the node's largest: TooLarge, nothing written.
    let big = "x".repeat((64 << 10) + 1);
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, put("big", &big, "")), Err(ErrCode::TooLarge));

    // The gateway's path over the data link reads what the cell wrote, and the cell what it writes.
    let acct = [("x-uno-account", "7"), ("x-uno-now", "1700000000000")];
    b.req(40, head("GET", "/internal/kv/default/greeting", &acct), b"");
    l.poll();
    let got = b.take();
    let Frame::GuardianResp { head: h, body } = &got[0].2.as_ref().unwrap().1 else { panic!() };
    let h: Value = serde_json::from_slice(h).unwrap();
    assert_eq!((h["status"].as_u64(), body.as_slice()), (Some(200), b"hello".as_slice()));
    assert!(h["headers"].as_array().unwrap().iter().any(|p| p[0] == "x-kv-version" && p[1] == v2.to_string().as_str()), "{h}");
    b.req(41, head("PUT", "/internal/kv/default/from-gw", &acct), b"gw");
    l.poll();
    assert_eq!(status_of(&b.take()[0].2.as_ref().unwrap().1).0, 200);
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, get("from-gw")), Ok(HostReply::Bytes(b"gw".to_vec())));
    // The gateway's probe and an account it did not vouch for.
    b.req(42, head("GET", "/internal/kv", &[("x-uno-now", "1700000000000")]), b"");
    b.req(43, head("GET", "/internal/kv/default/greeting", &[("x-uno-now", "1700000000000")]), b"");
    l.poll();
    let got = b.take();
    assert_eq!(status_of(&got[0].2.as_ref().unwrap().1), (200, json!({"kv": "guardian"})));
    assert_eq!(status_of(&got[1].2.as_ref().unwrap().1).0, 400);
    // The plan's limits ride on the gateway's request: a 10-byte value cap refuses an 11-byte value.
    b.req(44, head("PUT", "/internal/kv/default/v", &[("x-uno-account", "7"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "10")]), b"01234567890");
    l.poll();
    assert_eq!(status_of(&b.take()[0].2.as_ref().unwrap().1).0, 413);
    // The local route's deletes; the journal of the account's KV verifies.
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, HostCall::KvDelete { ns: ns(), key: b"greeting".to_vec() }), Ok(HostReply::Unit));
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, get("greeting")), Err(ErrCode::NotFound));
    assert_eq!(kv(&mut m, &mut port, &mut l, 7, HostCall::KvDelete { ns: ns(), key: b"greeting".to_vec() }), Ok(HostReply::Unit));
    assert_eq!(l.service.guardian.verify("kv:7").unwrap()["ok"], json!(true));
}

/// Node timers: the record of an app's timers over the manager's ring (`/internal/timers-rec`) lives in the
/// account's KV under the reserved `_uno_timers`: per account and app, out of the app's KV binding
/// and of the gateway's KV API, and not one of the account's namespaces.
#[test]
fn the_timers_record_of_an_app_is_the_nodes_alone() {
    use spark_proto::{ErrCode, HostCall, HostReply, HostResult};
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    let n = core::cell::Cell::new(200u64);
    let call = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, path: &str, method: &str, account: u64, app: &str, body: Vec<u8>| -> HostResult {
        n.set(n.get() + 1);
        let n = n.get();
        let acc = account.to_string();
        let hd = head(method, path, &[("x-uno-account", &acc), ("x-uno-app", app), ("x-uno-now", "1700000000000")]);
        let bytes = spark_proto::encode(n, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body });
        let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n, 1);
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        port.pump(l);
        let out = m.take();
        let Some(spark_proto::cell::CellIn::Result { result }) = spark_proto::head_from_bytes(out[0].1.as_ref().err().unwrap()) else { panic!("not a Result") };
        result
    };
    let rec = kv::TIMERS_REC_PATH;
    let t = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, method: &str, account: u64, app: &str, body: &[u8]| call(m, port, l, rec, method, account, app, body.to_vec());

    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 7, "bot", b""), Err(ErrCode::NotFound), "none yet");
    assert_eq!(t(&mut m, &mut port, &mut l, "PUT", 7, "bot", br#"{"account":7,"timers":[]}"#), Ok(HostReply::Unit));
    assert_eq!(t(&mut m, &mut port, &mut l, "PUT", 7, "bot", br#"{"account":7,"timers":[1]}"#), Ok(HostReply::Unit), "replaced");
    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 7, "bot", b""), Ok(HostReply::Bytes(br#"{"account":7,"timers":[1]}"#.to_vec())));
    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 7, "shop", b""), Err(ErrCode::NotFound), "per app");
    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 8, "bot", b""), Err(ErrCode::NotFound), "per account");
    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 0, "bot", b""), Err(ErrCode::Denied));
    assert_eq!(t(&mut m, &mut port, &mut l, "PUT", 7, "bot", &vec![b'x'; kv::TIMERS_REC_MAX + 1]), Err(ErrCode::TooLarge));
    assert_eq!(t(&mut m, &mut port, &mut l, "POST", 7, "bot", b"{}"), Err(ErrCode::BadArg));

    // The app's own KV binding does not reach it.
    let get = HostCall::KvGet { ns: kv::TIMERS_NS.into(), key: b"bot".to_vec() };
    assert_eq!(call(&mut m, &mut port, &mut l, kv::KV_CALL_PATH, "POST", 7, "bot", spark_proto::head_to_bytes(&get)), Err(ErrCode::Denied));
    // Nor does the gateway's KV API: neither reading it nor making a namespace of that name.
    let acct = [("x-uno-account", "7"), ("x-uno-now", "1700000000000")];
    b.req(50, head("GET", "/internal/kv/_uno_timers/bot", &acct), b"");
    b.req(51, head("PUT", "/internal/kv/_uno_timers/bot", &acct), b"{}");
    b.req(52, head("GET", "/internal/kv/%5Funo_timers", &acct), b"");
    b.req(53, head("POST", "/internal/kv", &acct), br#"{"name":"_uno_x"}"#);
    // ... and it is not one of the account's namespaces: a plan of one namespace still makes one.
    b.req(54, head("POST", "/internal/kv", &[("x-uno-account", "7"), ("x-uno-now", "1700000000000")]), br#"{"name":"mine"}"#);
    l.poll();
    let got = b.take();
    for g in &got[..4] {
        assert_eq!(status_of(&g.2.as_ref().unwrap().1).0, 404, "{:?}", status_of(&g.2.as_ref().unwrap().1));
    }
    assert_eq!(status_of(&got[4].2.as_ref().unwrap().1).0, 201);
    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 7, "bot", b""), Ok(HostReply::Bytes(br#"{"account":7,"timers":[1]}"#.to_vec())), "untouched");
    // LIST: all accounts' records with their soonest timer, in pages (the node's index of the
    // timers of apps not deployed there).
    assert_eq!(t(&mut m, &mut port, &mut l, "PUT", 9, "cron", br#"{"account":9,"timers":[{"next_ms":500},{"next_ms":200}]}"#), Ok(HostReply::Unit));
    assert_eq!(t(&mut m, &mut port, &mut l, "PUT", 9, "app2", br#"{"account":9,"timers":[{"next_ms":900}]}"#), Ok(HostReply::Unit));
    let list = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, after: &str| -> serde_json::Value {
        n.set(n.get() + 1);
        let hd = head("LIST", rec, &[(kv::TIMERS_AFTER_HEADER, after)]);
        let bytes = spark_proto::encode(n.get(), &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: vec![] });
        let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n.get(), 1);
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        port.pump(l);
        let out = m.take();
        let Some(spark_proto::cell::CellIn::Result { result: Ok(HostReply::Bytes(b)) }) = spark_proto::head_from_bytes(out[0].1.as_ref().err().unwrap()) else { panic!("not a list") };
        serde_json::from_slice(&b).unwrap()
    };
    let all = list(&mut m, &mut port, &mut l, "");
    assert_eq!(all, json!({"items": [[7, "bot", u64::MAX], [9, "app2", 900], [9, "cron", 200]], "after": null}), "{all}");
    assert_eq!(list(&mut m, &mut port, &mut l, "9/app2")["items"], json!([[9, "cron", 200]]), "from after the cursor");
    assert_eq!(list(&mut m, &mut port, &mut l, "7/bot")["items"].as_array().unwrap().len(), 2);
    assert_eq!(t(&mut m, &mut port, &mut l, "DELETE", 9, "cron", b""), Ok(HostReply::Unit));
    assert_eq!(t(&mut m, &mut port, &mut l, "DELETE", 9, "app2", b""), Ok(HostReply::Unit));
    assert_eq!(t(&mut m, &mut port, &mut l, "DELETE", 7, "bot", b""), Ok(HostReply::Unit));
    assert_eq!(list(&mut m, &mut port, &mut l, "")["items"], json!([]), "deleted records are not listed");
    assert_eq!(t(&mut m, &mut port, &mut l, "DELETE", 7, "bot", b""), Ok(HostReply::Unit), "gone is gone");
    assert_eq!(t(&mut m, &mut port, &mut l, "GET", 7, "bot", b""), Err(ErrCode::NotFound));
    assert_eq!(l.service.guardian.verify("kv:7").unwrap()["ok"], json!(true));
}

/// Edge KV batch: `env.KV.batch` / `env.KV.getWithVersion` of a cell from the edge (its `fetch` to
/// `kv.uno.invalid`, over the manager's ring): all or nothing, as on the gateway's path, in the
/// keys the cell's `Kv*` calls and the gateway's KV read; refusals in the gateway's words.
#[test]
fn a_cells_kv_batch_on_the_node_is_all_or_nothing() {
    use spark_proto::{HostCall, HostReply, HostResult};
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    let n = core::cell::Cell::new(300u64);
    let call = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, path: &str, account: u64, extra: &[(&str, &str)], body: Vec<u8>| -> HostResult {
        n.set(n.get() + 1);
        let n = n.get();
        let acc = account.to_string();
        let mut hv = vec![("x-uno-account", acc.as_str()), ("x-uno-app", "shop"), ("x-uno-now", "1700000000000")];
        hv.extend_from_slice(extra);
        let hd = head("POST", path, &hv);
        let bytes = spark_proto::encode(n, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body });
        let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n, 1);
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        port.pump(l);
        let out = m.take();
        let Some(spark_proto::cell::CellIn::Result { result }) = spark_proto::head_from_bytes(out[0].1.as_ref().err().unwrap()) else { panic!("not a Result") };
        result
    };
    let batch = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, route: &str, account: u64, body: Value| -> (u16, Value) {
        match call(m, port, l, &format!("{}{route}", kv::KV_BATCH_PATH), account, &[], body.to_string().into_bytes()) {
            Ok(HostReply::HttpResp { head, body }) => (head.status, serde_json::from_slice(&body).unwrap()),
            r => panic!("{r:?}"),
        }
    };

    // The first batch makes the namespace; every put of it gets the same version.
    let (st, v) = batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ops": [{"op": "put", "key": "a", "value": "1"}, {"op": "put", "key": "b", "value_b64": "AP8=", "if_version": 0}]}));
    assert_eq!(st, 200, "{v}");
    let ver = v["versions"][0].as_u64().unwrap();
    assert_eq!(v["versions"], json!([ver, ver]));
    // getWithVersion: text as value, bytes as value_b64.
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/get", 7, json!({"key": "a"})), (200, json!({"value": "1", "version": ver})));
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/get", 7, json!({"key": "b"})), (200, json!({"value_b64": "AP8=", "version": ver})));
    // A condition that does not hold: 409, nothing of the batch written.
    let (st, v) = batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ops": [{"op": "put", "key": "a", "value": "2"}, {"op": "check", "key": "b", "if_version": ver + 9}]}));
    assert_eq!((st, v["code"].as_str()), (409, Some("conflict")), "{v}");
    assert_eq!(call(&mut m, &mut port, &mut l, kv::KV_CALL_PATH, 7, &[], spark_proto::head_to_bytes(&HostCall::KvGet { ns: b"default".to_vec(), key: b"a".to_vec() })), Ok(HostReply::Bytes(b"1".to_vec())));
    // Conditions that hold: written; a delete answers 0; the cell's Kv* call sees it.
    let (st, v) = batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ops": [{"op": "put", "key": "a", "value": "2", "if_version": ver}, {"op": "delete", "key": "b"}, {"op": "check", "key": "c", "if_version": 0}]}));
    assert_eq!(st, 200, "{v}");
    assert!(v["versions"][0].as_u64().unwrap() > ver && v["versions"][1] == json!(0) && v["versions"][2] == json!(0), "{v}");
    assert_eq!(call(&mut m, &mut port, &mut l, kv::KV_CALL_PATH, 7, &[], spark_proto::head_to_bytes(&HostCall::KvGet { ns: b"default".to_vec(), key: b"a".to_vec() })), Ok(HostReply::Bytes(b"2".to_vec())));
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/get", 7, json!({"key": "b"})).0, 404);
    // Refusals: another namespace than the binding, another account's keys, bad requests.
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ns": "other", "ops": [{"op": "put", "key": "a", "value": "1"}]})).0, 403);
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/get", 8, json!({"key": "a"})).0, 404);
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/get", 0, json!({"key": "a"})).0, 403);
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ops": [{"op": "put", "key": "a", "value": "1"}, {"op": "put", "key": "a", "value": "2"}]})).0, 400);
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ops": [{"op": "check", "key": "a"}]})).0, 400);
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/batch", 7, json!({"ops": []})).0, 400);
    assert_eq!(batch(&mut m, &mut port, &mut l, "/v1/nope", 7, json!({})).0, 404);
    // The plan's value cap rides along as on `Kv*` calls.
    let r = call(&mut m, &mut port, &mut l, &format!("{}/v1/batch", kv::KV_BATCH_PATH), 7, &[("x-uno-kv-value-max", "3")], json!({"ops": [{"op": "put", "key": "z", "value": "four"}]}).to_string().into_bytes());
    let Ok(HostReply::HttpResp { head: rh, .. }) = r else { panic!("{r:?}") };
    assert_eq!(rh.status, 413);
    // Not on the data link: the gateway has its own batch.
    b.req(60, head("POST", &format!("{}/v1/get", kv::KV_BATCH_PATH), &[("x-uno-account", "7"), ("x-uno-now", "1700000000000")]), br#"{"key":"a"}"#);
    l.poll();
    assert_eq!(status_of(&b.take()[0].2.as_ref().unwrap().1).0, 404);
    assert_eq!(l.service.guardian.verify("kv:7").unwrap()["ok"], json!(true));
}

/// A KV write is one batch, and one batch has to fit in one record of the node's journal
/// (`max_batch`), so the node's geometry sets its largest value. Until 10.11 the batch was ≈ 2.7 N
/// (the value base64 in the journal entry and in the row); now a value above
/// `INLINE_MAX` is in the batch once and raw (`docs/KV_LARGE_VALUES.md`), ≈ 1.0 N.
#[test]
fn a_kv_writes_batch_is_about_its_value() {
    use std::sync::Arc;
    use uno_guardian_core::kv::{KvLimits, KvWrite};
    use uno_guardian_core::MemSink;
    let sink = Arc::new(MemSink::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::with_sink_empty(sink.clone()), NoRunner, NoRunner, clock, OpenPolicy, Config::default());
    let lim = KvLimits { bytes: 1 << 30, value_max: 2 << 20, namespaces: 10, local: false };
    g.kv_create_ns(7, "default", "app:shop", &lim).unwrap();
    for (i, n) in [100usize << 10, 1 << 20].into_iter().enumerate() {
        let before = sink.batches().len();
        let v = vec![b'v'; n];
        g.kv_write(7, "default", &format!("k{i}"), KvWrite::Put { value: &v, ttl: None, if_version: None }, &format!("id-{i}"), "app:shop", &lim).unwrap();
        let largest = sink.batches()[before..].iter().map(Vec::len).max().unwrap();
        println!("a {n}-byte value: a batch of {largest} bytes");
        assert!(largest > n && largest < n + 4096, "a {n}-byte value made a batch of {largest} bytes");
    }
}

/// Out-of-row KV blobs: values outside their rows read back the same — put, overwrite (large → large,
/// large → small → large), delete, `KV.batch` with small and large values — and after a restart
/// of the node (replay of the journal); a value no row refers to any more is gone from the store.
#[test]
fn large_kv_values_outside_their_rows_survive_overwrites_and_a_restart() {
    use std::sync::Arc;
    use uno_guardian_core::kv::{KvBatchOp, KvLimits, KvWrite, INLINE_MAX};
    use uno_guardian_core::{MemSink, Store};
    let sink = Arc::new(MemSink::new());
    let clock = || Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::with_sink_empty(sink.clone()), NoRunner, NoRunner, clock(), OpenPolicy, Config::default());
    let lim = KvLimits { bytes: 1 << 30, value_max: 2 << 20, namespaces: 10, local: false };
    g.kv_create_ns(7, "default", "app:shop", &lim).unwrap();
    let big = |c: u8, n: usize| (0..n).map(|i| c.wrapping_add(i as u8)).collect::<Vec<u8>>();
    let put = |k: &str, v: &[u8], id: &str| g.kv_write(7, "default", k, KvWrite::Put { value: v, ttl: None, if_version: None }, id, "app:shop", &lim).unwrap();
    put("a", &big(1, 300 << 10), "1");
    put("a", &big(2, 200 << 10), "2");
    put("b", &big(3, INLINE_MAX + 1), "3");
    put("b", b"small", "4");
    put("c", &big(4, 64 << 10), "5");
    put("c", b"x", "6");
    put("c", &big(5, 70 << 10), "7");
    put("d", &big(6, 10 << 10), "8");
    g.kv_write(7, "default", "d", KvWrite::Delete, "9", "app:shop", &lim).unwrap();
    g.kv_batch(7, "default", &[
        KvBatchOp::Put { key: "e".into(), value: big(7, 90 << 10), ttl: None, if_version: None },
        KvBatchOp::Put { key: "f".into(), value: b"tiny".to_vec(), ttl: None, if_version: None },
        KvBatchOp::Put { key: "a".into(), value: big(8, 120 << 10), ttl: None, if_version: None },
    ], "app:shop", &lim).unwrap();
    let want: [(&str, Option<Vec<u8>>); 6] = [
        ("a", Some(big(8, 120 << 10))),
        ("b", Some(b"small".to_vec())),
        ("c", Some(big(5, 70 << 10))),
        ("d", None),
        ("e", Some(big(7, 90 << 10))),
        ("f", Some(b"tiny".to_vec())),
    ];
    let check = |g: &Guardian<_, _, _, _, _>| {
        for (k, v) in &want {
            assert_eq!(g.kv_get(7, "default", k).unwrap().map(|x| x.value).as_ref(), v.as_ref(), "key {k}");
        }
    };
    check(&g);
    drop(g);
    // The node restarts: everything comes back from the journal alone.
    let (store, _) = MemStore::with_sink(Arc::new(sink.restarted())).expect("replay");
    let blobs = store.scan("s/kv:7/b/").unwrap();
    assert_eq!(blobs.len(), 3, "only the values a row refers to: a, c, e — {:?}", blobs.iter().map(|b| &b.0).collect::<Vec<_>>());
    let g2 = Guardian::new(store, NoRunner, NoRunner, clock(), OpenPolicy, Config::default());
    check(&g2);
    assert_eq!(g2.verify("kv:7").unwrap()["ok"], serde_json::json!(true));
}

/// 1 MiB KV value through the node's data path — the guardian's store
/// over the real Storage PD (its native harness) with the cell system's geometry: 4 MiB rings, the
/// M1_SPEC mirror slot (a batch of 2 093 008 bytes), 16 MiB segments, a 2 MiB data region to the
/// driver. Written and read at 1 MiB (the paid plan's value, the node's `VALUE_MAX`); one byte more
/// is the plan's `too_large`, and Free's 64 KiB still holds without the plan's header. The batch is
/// read back from the device by its LSN (the copy's catch-up). Both routes in — the edge's
/// `Kv*` call over the manager's ring and the gateway's `/internal/kv` over the data link — take the
/// largest value one ring message carries as one message, and 1 MiB in parts both ways (step 3;
/// the data link's parts, `caps=parts`), and read it back; an old gateway (no `x-uno-parts`)
/// keeps the one-message limit. After a restart everything is replayed from the device.
#[test]
fn a_one_mib_kv_value_goes_through_the_nodes_journal_on_the_storage_pd() {
    use spark_bmsg::{CELL_MSG_MAX, DATA_MSG_MAX};
    use spark_proto::{HostCall, HostReply, HostResult};
    use std::cell::RefCell;
    use std::rc::Rc;
    use uno_guardian_core::kv::KvWrite;
    use uno_guardian_core::{JournalRead, JournalSink, Request, Store};
    use uno_storage_pd::harness::{Harness, HarnessConfig};
    use uno_storage_pd::link::LinkSink;
    use uno_storage_pd::pd::Config as PdConfig;
    use uno_store_log::{BlockDevice, DevError, FormatOptions, MemDevice};

    /// A device that outlives a boot of the node.
    #[derive(Clone)]
    struct Dev(Rc<RefCell<MemDevice>>);
    impl BlockDevice for Dev {
        fn blocks(&self) -> u64 {
            RefCell::borrow(&self.0).blocks()
        }
        fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), DevError> {
            self.0.borrow_mut().read(lba, buf)
        }
        fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), DevError> {
            self.0.borrow_mut().write(lba, buf)
        }
        fn flush(&mut self) -> Result<(), DevError> {
            self.0.borrow_mut().flush()
        }
    }
    type Node = MemStore<LinkSink<Harness<Dev>>>;
    type OpLoop = DataLoop<Node, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    const SEG: u32 = 4096;
    const MIR: u32 = 513;
    let dev = Dev(Rc::new(RefCell::new(MemDevice::new(2 + 2 * MIR as u64 + 4 * SEG as u64))));
    let open = |dev: &Dev| -> Node {
        let pd = PdConfig {
            format_blank: Some(FormatOptions { disk_uuid: [5; 16], node_uuid: [6; 16], seg_blocks: SEG, mirror_blocks: MIR }),
            ckpt_bytes: 1 << 40,
            ckpt_batches: 1 << 40,
            snap_chunk: 64 << 10,
        };
        let (h, link) = Harness::boot(dev.clone(), HarnessConfig { queue_capacity: 128, data_blocks: 512, ring_size: 4 << 20, reorder: true, seed: 7, pd });
        MemStore::with_sink(LinkSink::open(link, h).expect("the storage opens")).expect("replay").0
    };
    let clock = || Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let value = |n: usize, seed: u8| (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect::<Vec<u8>>();
    let req = |headers: &[(&str, &str)]| Request {
        method: "PUT".into(),
        path: "/".into(),
        query: String::new(),
        headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        body: Vec::new(),
    };
    // The plan's value cap from the caller, the node's at most; Free's without it.
    let paid = kv::limits(&req(&[("x-uno-kv-value-max", "1048576"), ("x-uno-kv-bytes", "1073741824")]));
    assert_eq!((kv::VALUE_MAX, paid.value_max), (1 << 20, 1 << 20));
    assert_eq!(kv::limits(&req(&[("x-uno-kv-value-max", "2097152")])).value_max, 1 << 20);
    let free = kv::limits(&req(&[]));
    assert_eq!(free.value_max, 64 << 10);

    let store = open(&dev);
    assert_eq!(store.sink().max_batch(), Some(2_093_008), "the M1_SPEC mirror slot's record, under the 4 MiB rings' frame");
    let ops = Arc::new(DeferredOps::new());
    let g = Guardian::new(store, ops.clone(), NoRunner, clock(), OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    // the store's path: 1 MiB written, read, and its batch read back from the device
    let g = &l.service.guardian;
    g.kv_create_ns(7, "default", "app:shop", &paid).unwrap();
    let full = value(1 << 20, 1);
    g.kv_write(7, "default", "full", KvWrite::Put { value: &full, ttl: None, if_version: None }, "", "app:shop", &paid).unwrap();
    let lsn = g.store.watermark();
    assert!(g.kv_get(7, "default", "full").unwrap().is_some_and(|v| v.value == full));
    let JournalRead::Found(batch) = g.store.sink().read_batch(lsn).unwrap() else { panic!("batch {lsn} not read back") };
    assert!(batch.len() > 1 << 20 && batch.len() < (1 << 20) + 4096, "the batch of a 1 MiB value: {} bytes", batch.len());
    let over = value((1 << 20) + 1, 2);
    let e = g.kv_write(7, "default", "over", KvWrite::Put { value: &over, ttl: None, if_version: None }, "", "app:shop", &paid).unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (413, "KV_VALUE_TOO_LARGE"), "{e:?}");
    let e = g.kv_write(7, "default", "free", KvWrite::Put { value: &value((64 << 10) + 1, 3), ttl: None, if_version: None }, "", "app:shop", &free).unwrap_err();
    assert_eq!(e.status, 413);
    g.kv_write(7, "default", "free", KvWrite::Put { value: &value(64 << 10, 3), ttl: None, if_version: None }, "", "app:shop", &free).unwrap();

    // the edge's route: the largest value one message to the guardian carries
    let paid_h = [("x-uno-kv-value-max", "1048576"), ("x-uno-kv-bytes", "1073741824")];
    let call_bytes = |n: u64, call: &HostCall| {
        let mut hv = vec![("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "9"), ("x-uno-now", "1700000000000")];
        hv.extend_from_slice(&paid_h);
        spark_proto::encode(n, &Frame::GuardianReq { head: head("POST", kv::KV_CALL_PATH, &hv).to_string().into_bytes(), body: spark_proto::head_to_bytes(call) })
    };
    let put = |v: Vec<u8>| HostCall::KvPut { ns: b"default".to_vec(), key: b"edge".to_vec(), value: v, opts: Vec::new() };
    let around = call_bytes(500, &put(vec![0; 1 << 20])).len() - (1 << 20);
    let edge = value(CELL_MSG_MAX - around, 4);
    println!("the edge's route: a value of {} bytes at most in one message ({around} bytes around it)", edge.len());
    assert!(call_bytes(500, &put(value(edge.len() + 1, 4))).len() > CELL_MSG_MAX);
    let mut n = 500u64;
    let mut kv_call = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, call: HostCall| -> HostResult {
        n += 1;
        let bytes = call_bytes(n, &call);
        let mut h = MsgHdr::new(spark_bmsg::K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n, 1);
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        port.pump(l);
        // whole messages, or parts gathered as the manager does (multi-part transfer)
        let out = take_whole(m);
        assert_eq!((out.len(), out[0].0.kind), (1, spark_bmsg::K_SPACE_RESULT));
        result_in(&out[0].1)
    };
    assert!(matches!(kv_call(&mut m, &mut port, &mut l, put(edge.clone())), Ok(HostReply::Int(_))));
    assert_eq!(kv_call(&mut m, &mut port, &mut l, HostCall::KvGet { ns: b"default".to_vec(), key: b"edge".to_vec() }), Ok(HostReply::Bytes(edge.clone())));
    assert_eq!(kv_call(&mut m, &mut port, &mut l, HostCall::KvGet { ns: b"default".to_vec(), key: b"full".to_vec() }), Ok(HostReply::Bytes(full.clone())), "1 MiB goes back to the manager in parts (step 3)");

    // the gateway's route over the data link: a value that fits one message goes as one, and so
    // does its answer, byte for byte as before — with or without the gateway's `x-uno-parts`
    let gw_h = [("x-uno-account", "7"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "1048576"), ("x-uno-kv-bytes", "1073741824"), ("content-type", "application/octet-stream")];
    let parts_h = [("x-uno-account", "7"), ("x-uno-now", "1700000000000"), ("x-uno-parts", "1048576")];
    let gw_put = |id: u64, v: Vec<u8>| spark_proto::encode(id, &Frame::GuardianReq { head: head("PUT", "/internal/kv/default/gw", &gw_h).to_string().into_bytes(), body: v });
    let around = gw_put(40, vec![0; 1 << 20]).len() - (1 << 20);
    let gw = value(DATA_MSG_MAX - around, 5);
    println!("the gateway's route: a value of {} bytes at most in one message ({around} bytes around it)", gw.len());
    assert_eq!(b.parts(40, head("PUT", "/internal/kv/default/gw", &gw_h), &gw), 1);
    l.poll();
    assert_eq!(status_of(&b.take()[0].2.as_ref().unwrap().1).0, 200);
    for (id, h) in [(41, &gw_h[..2]), (42, &parts_h[..])] {
        b.req(id, head("GET", "/internal/kv/default/gw", h), b"");
        l.poll();
        let got = answers(&b.take());
        assert_eq!(got.len(), 1);
        assert!(got[0].1 == 200 && got[0].2 == gw && got[0].3 == 1, "the gateway reads back what it wrote in one message ({} bytes, {} frames)", got[0].2.len(), got[0].3);
    }
    assert_eq!(l.stats.parts_out, 0);

    // 1 MiB: in parts to the node (the gateway's `caps=parts`), and back in parts to a gateway that
    // takes them; an old gateway still hears "ask for less"
    let sent = b.parts(43, head("PUT", "/internal/kv/default/gw-full", &gw_h), &full);
    assert!(sent > 1 && l.poll() && l.stats.parts_in == sent as u64);
    let got = answers(&b.take());
    assert_eq!((got.len(), got[0].0, got[0].1), (1, 43, 200), "{:?}", String::from_utf8_lossy(&got[0].2));
    assert_eq!(l.gathering(), (0, 0), "nothing is held once the request is whole");
    b.req(44, head("GET", "/internal/kv/default/gw-full", &parts_h), b"");
    l.poll();
    let got = answers(&b.take());
    assert!(got.len() == 1 && got[0].1 == 200 && got[0].3 > 1, "{} frames", got[0].3);
    assert!(got[0].2 == full, "the gateway reads back 1 MiB ({} bytes)", got[0].2.len());
    b.req(45, head("GET", "/internal/kv/default/gw-full", &gw_h[..2]), b"");
    l.poll();
    let got = answers(&b.take());
    assert_eq!((got[0].1, got[0].3), (503, 1), "an old gateway: one message, as before");
    // 1 MiB + 1: gathered (under the plan's value + 64 KiB) and refused by the KV as on the edge
    b.parts(46, head("PUT", "/internal/kv/default/gw-over", &gw_h), &over);
    l.poll();
    let got = answers(&b.take());
    assert_eq!((got.len(), got[0].1), (1, 413));
    assert_eq!(serde_json::from_slice::<Value>(&got[0].2).unwrap()["error"], json!("KV_VALUE_TOO_LARGE"), "{}", String::from_utf8_lossy(&got[0].2));

    // `env.KV.batch` on the gateway's path: its JSON (spark-gw `wire::batch`, the value in
    // base64) of one 1 MiB put is ~1.4 MiB, gathered under the base64 of the plan's value + 64 KiB
    // (`parts::BATCH_REQ_MAX`), written and read back; one byte over that bound is 413 on the first
    // part, nothing kept; Free (64 KiB) is held to the base64 of 64 KiB + 64 KiB
    {
        use base64::Engine as _;
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        let batch = |key: &str, v: &[u8]| json!({"ops": [{"op": "put", "key": key, "value_b64": b64(v), "ttl": null, "if_version": null}, {"op": "delete", "key": "nothing", "if_version": null}]}).to_string().into_bytes();
        let gw_b = [("x-uno-account", "7"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "1048576"), ("x-uno-kv-bytes", "1073741824"), ("content-type", "application/json")];
        let body = batch("gw-batch", &full);
        assert!(body.len() > (1 << 20) + (64 << 10) && body.len() <= parts::BATCH_REQ_MAX, "{} bytes", body.len());
        let sent = b.parts(47, head("POST", "/internal/kv/default", &gw_b), &body);
        assert!(sent > 1 && l.poll());
        let got = answers(&b.take());
        assert_eq!((got.len(), got[0].0, got[0].1), (1, 47, 200), "{}", String::from_utf8_lossy(&got[0].2));
        assert_eq!(serde_json::from_slice::<Value>(&got[0].2).unwrap()["versions"].as_array().map(Vec::len), Some(2));
        assert_eq!(l.gathering(), (0, 0));
        b.req(48, head("GET", "/internal/kv/default/gw-batch", &parts_h), b"");
        l.poll();
        let got = answers(&b.take());
        assert!(got.len() == 1 && got[0].1 == 200 && got[0].2 == full, "the batch's 1 MiB read back ({} bytes)", got[0].2.len());
        // one byte over the batch's bound: 413 on the first part, nothing reserved
        let refused = l.stats.parts_refused;
        b.frame(49, Frame::GuardianPart { head: head("POST", "/internal/kv/default", &gw_b).to_string().into_bytes(), total: parts::BATCH_REQ_MAX as u64 + 1, offset: 0, data: vec![b'{'; 1000] });
        l.poll();
        assert_eq!(answers(&b.take()).iter().map(|a| (a.0, a.1)).collect::<Vec<_>>(), [(49, 413)]);
        assert_eq!((l.gathering(), l.stats.parts_refused), ((0, 0), refused + 1));
        // Free: its batch of a 64 KiB value fits one message; its bound is the base64 of 64 KiB + 64 KiB
        let gw_free = [("x-uno-account", "7"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "65536"), ("x-uno-kv-bytes", "1073741824"), ("content-type", "application/json")];
        assert_eq!(b.parts(50, head("POST", "/internal/kv/default", &gw_free), &batch("gw-free", &value(64 << 10, 6))), 1);
        l.poll();
        assert_eq!(answers(&b.take())[0].1, 200);
        b.frame(51, Frame::GuardianPart { head: head("POST", "/internal/kv/default", &gw_free).to_string().into_bytes(), total: parts::b64_len(64 << 10) as u64 + (64 << 10) + 1, offset: 0, data: vec![b'{'; 1000] });
        l.poll();
        assert_eq!(answers(&b.take()).iter().map(|a| (a.0, a.1)).collect::<Vec<_>>(), [(51, 413)]);
        // a batch whose 1 MiB + 1 value fits the bound in base64: gathered, refused by the KV
        b.parts(52, head("POST", "/internal/kv/default", &gw_b), &batch("gw-batch-over", &over));
        l.poll();
        let got = answers(&b.take());
        assert_eq!((got.len(), got[0].1), (1, 413), "{}", String::from_utf8_lossy(&got[0].2));
        assert_eq!(l.gathering(), (0, 0));
    }
    assert_eq!(l.service.guardian.verify("kv:7").unwrap()["ok"], json!(true));

    // a restart: the node replays it all from the device
    drop((b, l, m, port));
    let g2 = Guardian::new(open(&dev), NoRunner, NoRunner, clock(), OpenPolicy, Config::default());
    for (k, v) in [("full", &full), ("edge", &edge), ("gw", &gw), ("gw-full", &full)] {
        assert!(g2.kv_get(7, "default", k).unwrap().is_some_and(|x| x.value == *v), "key {k} after the restart");
    }
    assert!(g2.kv_get(7, "default", "over").unwrap().is_none() && g2.kv_get(7, "default", "gw-over").unwrap().is_none());
    assert_eq!(g2.verify("kv:7").unwrap()["ok"], json!(true));
}

/// A space belongs to an account (SPACES_PUBLIC «Pending decision» 1): on the node, both ways a
/// function's call arrives — over the data link from the gateway (`x-uno-ceiling` in the head) and
/// over the node-local route from the manager (the registered ceiling) — reach only the caller's
/// account's spaces, whatever the ceiling; the refusal is the same `403 ticket_invalid` object a
/// ceiling's refusal is. The space created by account 7's function is 7's; one made with no owner
/// is reached by no function; KV stays per account.
#[test]
fn a_function_on_the_node_reaches_only_its_own_accounts_spaces() {
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, OpenPolicy, Config::default());
    let svc = Service::new(g, vp());
    let call = |local: bool, account: u64, ceiling: Option<&str>, method: &str, path: &str, body: &str| -> (u16, Value) {
        let mut headers = vec![("x-uno-account".to_string(), account.to_string()), ("x-uno-app".into(), "todo".into()), ("x-uno-invocation".into(), "9".into())];
        if let Some(c) = ceiling {
            headers.push(("x-uno-ceiling".into(), c.into()));
        }
        let req = Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.as_bytes().to_vec() };
        let a = if local { svc.handle_local(&req) } else { svc.handle(&req) };
        (a.status, serde_json::from_slice(&a.body).unwrap_or(Value::Null))
    };
    let wide = "space:create:todo, read:todo, op:todo/insert";
    let def = r#"{"tables":{"tasks":{}},"policy":"permit(principal, action, resource);"}"#;
    // Account 7's function creates todo:main over the data link: the space is 7's.
    let (st, v) = call(false, 7, Some(wide), "PUT", "/internal/space/todo%3Amain", def);
    assert_eq!(st, 200, "{v}");
    assert_eq!(svc.guardian.meta("todo:main").unwrap().unwrap().owner, Some(7));
    assert_eq!(svc.guardian.entry("todo:main", 0).unwrap().unwrap().args["owner"], json!(7));
    // Both accounts' apps have the same ceiling, registered for the node-local route.
    for acc in [7u64, 8] {
        let path = format!("/internal/apps/{acc}/todo");
        let r = svc.handle(&Request { method: "PUT".into(), path, query: String::new(), headers: vec![], body: json!({"space_ticket": wide}).to_string().into_bytes() });
        assert_eq!(r.status, 200);
    }
    let ins = |id: &str| json!({"op": "insert", "args": {"table": "tasks", "id": id, "row": {"t": id}}, "id": id}).to_string();
    let denied = |(st, v): (u16, Value), what: &str| {
        assert_eq!((st, v["error"].as_str()), (403, Some("ticket_invalid")), "{what}: {v}");
        assert!(v["message"].as_str().unwrap().contains("another account"), "{what}: {v}");
    };
    for local in [false, true] {
        let c = if local { None } else { Some(wide) };
        let route = if local { "node-local" } else { "data link" };
        // Its own account: op, query, head.
        let (st, v) = call(local, 7, c, "POST", "/internal/space/todo:main/op", &ins(&format!("own-{local}")));
        assert_eq!(st, 200, "{route}: {v}");
        let (st, v) = call(local, 7, c, "POST", "/internal/space/todo:main/query", r#"{"table":"tasks"}"#);
        assert_eq!((st, v["rows"].as_array().map(|a| a.len()).unwrap_or(0) > 0), (200, true), "{route}: {v}");
        assert_eq!(call(local, 7, c, "GET", "/internal/space/todo:main/head", "").0, 200, "{route}");
        // Another account, the same ceiling: refused.
        denied(call(local, 8, c, "POST", "/internal/space/todo:main/op", &ins(&format!("other-{local}"))), route);
        denied(call(local, 8, c, "POST", "/internal/space/todo:main/query", r#"{"table":"tasks"}"#), route);
        denied(call(local, 8, c, "GET", "/internal/space/todo:main/head", ""), route);
        denied(call(local, 8, c, "PUT", "/internal/space/todo%3Amain", def), route);
        // KV: unchanged — another account's KV is refused before the space is looked at.
        let (st, v) = call(local, 8, Some("read:kv"), "POST", "/internal/space/kv:7/query", r#"{"table":"kv"}"#);
        assert_eq!((st, v["error"].as_str()), (403, Some("ticket_invalid")), "{route}: {v}");
    }
    assert_eq!(svc.guardian.journal("todo:main").unwrap().len(), 3, "genesis and the two own inserts; nothing of account 8's");
    // A space made with no owner (before owners were recorded): no function reaches it.
    let admin = format!("Bearer {}", vt(1, "ops", "todo:old", "admin"));
    let r = svc.handle(&Request { method: "PUT".into(), path: "/v1/spaces/todo:old".into(), query: String::new(), headers: vec![("authorization".into(), admin)], body: def.as_bytes().to_vec() });
    assert_eq!(r.status, 200);
    for local in [false, true] {
        let (st, v) = call(local, 7, if local { None } else { Some(wide) }, "GET", "/internal/space/todo:old/head", "");
        assert_eq!((st, v["error"].as_str()), (403, Some("ticket_invalid")), "{v}");
        assert!(v["message"].as_str().unwrap().contains("no owning account"), "{v}");
    }
}

/// Names per account on the node (`uno_guardian_core::names`), as host N: the gateway's
/// deploy defines `todo:main` for accounts 7 and 8 over the data link (`x-uno-space-names:
/// account`, create only); their cells reach their own `todo:main` over the data link and over the
/// node-local route (no ceiling header: the registered one), and never each other's.
#[test]
fn names_per_account_on_the_node_two_accounts_have_their_own_todo_main() {
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, OpenPolicy, Config::default());
    let svc = Service::new(g, vp());
    let call = |local: bool, account: u64, ceiling: Option<&str>, method: &str, path: &str, extra: &[(&str, &str)], body: &str| -> (u16, Value) {
        let mut headers = vec![("x-uno-account".to_string(), account.to_string()), ("x-uno-app".into(), "todo".into()), ("x-uno-invocation".into(), "9".into())];
        if let Some(c) = ceiling {
            headers.push(("x-uno-ceiling".into(), c.into()));
        }
        headers.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let req = Request { method: method.into(), path: path.into(), query: String::new(), headers, body: body.as_bytes().to_vec() };
        let a = if local { svc.handle_local(&req) } else { svc.handle(&req) };
        (a.status, serde_json::from_slice(&a.body).unwrap_or(Value::Null))
    };
    let deploy = [("x-uno-space-names", "account"), ("x-uno-space-create", "absent")];
    let def = r#"{"tables":{"tasks":{}},"policy":"permit(principal, action, resource);"}"#;
    let app = "read:todo:main, op:todo:main/insert";
    for acc in [7u64, 8] {
        let (st, v) = call(false, acc, Some("space:create:todo:main"), "PUT", "/internal/space/todo%3Amain", &deploy, def);
        assert_eq!((st, v["created"].clone(), v["space"].clone()), (200, json!(true), json!(format!("todo:_{acc}_main"))), "{v}");
        assert_eq!(svc.guardian.meta(&format!("todo:_{acc}_main")).unwrap().unwrap().owner, Some(acc));
        let (st, v) = call(false, acc, Some("space:create:todo:main"), "PUT", "/internal/space/todo%3Amain", &deploy, def);
        assert_eq!((st, v["created"].clone()), (200, json!(false)), "a redeploy: {v}");
        let r = svc.handle(&Request { method: "PUT".into(), path: format!("/internal/apps/{acc}/todo"), query: String::new(), headers: vec![], body: json!({"space_ticket": app}).to_string().into_bytes() });
        assert_eq!(r.status, 200);
    }
    assert!(svc.guardian.meta("todo:main").unwrap().is_none());
    let ins = |id: &str| json!({"op": "insert", "args": {"table": "tasks", "id": id, "row": {"t": id}}, "id": id}).to_string();
    for local in [false, true] {
        let c = if local { None } else { Some(app) };
        for acc in [7u64, 8] {
            let (st, v) = call(local, acc, c, "POST", "/internal/space/todo:main/op", &[], &ins(&format!("{acc}-{local}")));
            assert_eq!(st, 200, "{v}");
        }
    }
    for local in [false, true] {
        let c = if local { None } else { Some(app) };
        for acc in [7u64, 8] {
            let (st, v) = call(local, acc, c, "POST", "/internal/space/todo:main/query", &[], r#"{"table":"tasks"}"#);
            let ids: Vec<&str> = v["rows"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
            assert_eq!((st, ids), (200, vec![format!("{acc}-false").as_str(), format!("{acc}-true").as_str()]), "local {local}");
        }
        // Account 8 names 7's internal id: still 7's, refused.
        let (st, v) = call(local, 8, if local { None } else { Some("read:todo") }, "GET", "/internal/space/todo:_7_main/head", &[], "");
        assert_eq!(st, 403, "{v}");
    }
    // The genesis and two inserts each, nothing else (the redeploys wrote nothing).
    assert_eq!(svc.guardian.journal("todo:_7_main").unwrap().len(), 3);
    assert_eq!(svc.guardian.journal("todo:_8_main").unwrap().len(), 3);
}

// ---------------------------------------------------------------- one message in parts (multi-part ring transfer)

/// The manager's side of a message in parts: its own header and payload cut into `K_PART`s of
/// `piece` bytes, sent in a row under transfer number `xfer`.
fn put_in_parts(m: &mut Manager, xfer: u64, inner: MsgHdr, payload: &[u8], piece: usize) {
    let mut stream = MsgHdr { len: payload.len() as u32, ..inner }.to_bytes().to_vec();
    stream.extend_from_slice(payload);
    for (off, n) in spark_proto::cont::pieces(stream.len(), piece) {
        let h = spark_bmsg::part(xfer, stream.len(), off, n);
        assert!(h.valid_from_manager(), "the guardian's gate takes the part: {h:?}");
        assert_eq!(m.w.put(&h, &[&stream[off..off + n]]), Ok(true));
    }
}

/// What the guardian put on its ring, as the manager reads it: whole messages as they are, parts
/// gathered under the manager's bound and passed through its gate for a whole message. Returns
/// `(header, payload, how many ring messages it came in)`.
fn take_whole(m: &mut Manager) -> Vec<(MsgHdr, Vec<u8>, usize)> {
    use spark_proto::cont::{Assembly, Push};
    let mut out = Vec::new();
    let mut a = Assembly::new(spark_bmsg::MSG_HDR + spark_bmsg::CALL_MSG_MAX);
    let (mut xfer, mut n) = (0, 0);
    for (h, p) in m.take() {
        let p = p.expect_err("not a job");
        if h.kind != spark_bmsg::K_PART {
            assert!(!a.open(), "a message in the middle of another's parts");
            out.push((h, p, 1));
            continue;
        }
        assert!(h.a == 0 || h.inv == xfer, "the parts of one message come in a row");
        (xfer, n) = (h.inv, if h.a == 0 { 1 } else { n + 1 });
        match a.push(h.b as usize, h.a as usize, &p) {
            Push::More => {}
            Push::Whole(stream) => {
                let (inner, payload) = spark_bmsg::whole(&stream).expect("a header and its payload");
                assert!(inner.valid_for_manager_from_guardian_whole(), "the manager's gate for a whole message: {inner:?}");
                out.push((inner, payload.to_vec(), n));
            }
            x => panic!("{x:?}"),
        }
    }
    assert!(!a.open(), "a message whose last part never came");
    out
}

fn result_in(p: &[u8]) -> spark_proto::HostResult {
    let Some(spark_proto::cell::CellIn::Result { result }) = spark_proto::head_from_bytes(p) else { panic!("not a Result") };
    result
}

/// Multi-part ring transfer: a `KvPut` whose value does not fit one ring message reaches the guardian in parts,
/// and the answer to its `KvGet` goes back in parts; a message that fits stays one message.
#[test]
fn a_kv_value_larger_than_one_ring_message_crosses_the_port_in_parts() {
    use spark_bmsg::{CALL_MSG_MAX, CELL_MSG_MAX, K_SPACE_CALL, K_SPACE_RESULT, PART_MAX};
    use spark_proto::{ErrCode, HostCall, HostReply};
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    let n = core::cell::Cell::new(300u64);
    // The manager's K_SPACE_CALL for a cell's Kv* call under a paid plan's value limit (1 MiB):
    // whole if it fits one ring message and `piece` is 0, else in parts.
    let send = |m: &mut Manager, call: &HostCall, piece: usize| -> u64 {
        n.set(n.get() + 1);
        let n = n.get();
        let hd = head("POST", kv::KV_CALL_PATH, &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "9"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "1048576")]);
        let bytes = spark_proto::encode(n, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: spark_proto::head_to_bytes(call) });
        let mut h = MsgHdr::new(K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n, 1);
        if piece == 0 {
            assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        } else {
            put_in_parts(m, 1000 + n, h, &bytes, piece);
        }
        n
    };
    let value = |len: usize| -> Vec<u8> { (0..len).map(|i| (i * 7 % 251) as u8).collect() };
    let put = |key: &str, v: &[u8]| HostCall::KvPut { ns: b"default".to_vec(), key: key.into(), value: v.to_vec(), opts: Vec::new() };
    let get = |key: &str| HostCall::KvGet { ns: b"default".to_vec(), key: key.into() };

    // 1. Small parts, to see the mechanism with a value the node takes today: 300 KiB in parts of
    //    50 KiB; the answer (a version) fits and is one message.
    (port.msg_max, port.part_max) = (32 << 10, 20 << 10);
    let v300 = value(300 << 10);
    let id = send(&mut m, &put("big", &v300), 50 << 10);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert_eq!((out.len(), out[0].0.kind, out[0].0.inv, out[0].0.a, out[0].2), (1, K_SPACE_RESULT, id, 1, 1));
    assert!(matches!(result_in(&out[0].1), Ok(HostReply::Int(v)) if v > 0));
    assert_eq!((port.stats.parts_in, port.stats.parts_out, port.stats.parts_dropped, port.stats.bad_msgs), (1, 0, 0, 0));
    // its answer is over this port's one message: it comes back in parts of at most 20 KiB
    let id = send(&mut m, &get("big"), 0);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert_eq!((out.len(), out[0].0.kind, out[0].0.inv, out[0].0.a), (1, K_SPACE_RESULT, id, 1));
    assert_eq!(out[0].2, (spark_bmsg::MSG_HDR + out[0].1.len()).div_ceil(20 << 10), "every part but the last is full");
    assert_eq!(result_in(&out[0].1), Ok(HostReply::Bytes(v300.clone())));
    assert_eq!((port.stats.parts_out, port.stats.space_calls), (1, 2));
    // a small value's answer stays one message, parts or no parts on the way in
    send(&mut m, &put("small", b"hi"), 7);
    send(&mut m, &get("small"), 0);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert_eq!((out.len(), out[0].2, out[1].2), (2, 1, 1));
    assert_eq!(result_in(&out[1].1), Ok(HostReply::Bytes(b"hi".to_vec())));

    // 2. The node's own sizes: the largest value it takes (`kv::VALUE_MAX`: 1 MiB),
    //    parts of `PART_MAX`. What fits one ring message goes as one.
    (port.msg_max, port.part_max) = (CELL_MSG_MAX, PART_MAX);
    let vmax = value(kv::VALUE_MAX);
    let outs = port.stats.parts_out;
    let id = send(&mut m, &put("max", &vmax), PART_MAX);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert!(matches!(result_in(&out[0].1), Ok(HostReply::Int(_))), "{:?}", result_in(&out[0].1));
    assert_eq!(out[0].0.inv, id);
    send(&mut m, &get("max"), 0);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert_eq!(result_in(&out[0].1), Ok(HostReply::Bytes(vmax.clone())));
    let in_parts = out[0].1.len() > CELL_MSG_MAX;
    assert_eq!((out[0].2 > 1, port.stats.parts_out - outs), (in_parts, in_parts as u64), "in parts exactly when it does not fit one message");
    assert!(out[0].1.len() <= CALL_MSG_MAX);
    // one byte over the node's largest value: refused, in parts or not, and the node goes on
    let over = value(kv::VALUE_MAX + 1);
    send(&mut m, &put("over", &over), PART_MAX);
    port.pump(&mut l);
    assert_eq!(result_in(&take_whole(&mut m)[0].1), Err(ErrCode::TooLarge));
    send(&mut m, &get("max"), 0);
    port.pump(&mut l);
    assert_eq!(result_in(&take_whole(&mut m)[0].1), Ok(HostReply::Bytes(vmax)));
    assert_eq!((port.stats.parts_dropped, port.stats.bad_msgs), (0, 0));
    // the plan's limit is still the plan's: Free's 64 KiB (no header) refuses 300 KiB sent in parts
    n.set(n.get() + 1);
    let hd = head("POST", kv::KV_CALL_PATH, &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-now", "1700000000000")]);
    let bytes = spark_proto::encode(n.get(), &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: spark_proto::head_to_bytes(&put("free", &v300)) });
    let mut h = MsgHdr::new(K_SPACE_CALL, bytes.len());
    (h.inv, h.a) = (n.get(), 1);
    put_in_parts(&mut m, 5, h, &bytes, PART_MAX);
    port.pump(&mut l);
    assert_eq!(result_in(&take_whole(&mut m)[0].1), Err(ErrCode::TooLarge));
}

/// Large KV batch on the edge's path: a cell's `env.KV.batch` with one 1 MiB binary value (JSON with
/// `value_b64`, ~1.4 MiB) reaches the guardian over the manager's ring in parts, as the manager
/// sends it (`/internal/kv-batch/v1/batch`, the plan's limits in the head), up to
/// `GUARDIAN_CALL_MAX` with its frame; one byte over is refused on its first part, a value over
/// the plan's is 413, Free's plan refuses the 1 MiB batch — and nothing of a refused batch is kept.
#[test]
fn a_kv_batch_with_a_1_mib_value_from_the_edge_crosses_the_port_in_parts() {
    use base64::Engine as _;
    use spark_bmsg::{GUARDIAN_CALL_MAX, KV_BATCH_BODY_MAX, K_SPACE_CALL, MSG_HDR, PART_MAX};
    use spark_proto::{ErrCode, HostCall, HostReply};
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    let n = core::cell::Cell::new(500u64);
    let paid = [("x-uno-kv-bytes", "1073741824"), ("x-uno-kv-value-max", "1048576")];
    // the manager's request for the cell's batch (kv_batch_local), the whole frame's length
    let frame = |path: &str, limits: &[(&str, &str)], body: &[u8]| -> (MsgHdr, Vec<u8>) {
        n.set(n.get() + 1);
        let mut hs = vec![("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-invocation", "9"), ("x-uno-now", "1700000000000")];
        hs.extend_from_slice(limits);
        let hd = head("POST", path, &hs);
        let bytes = spark_proto::encode(n.get(), &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: body.to_vec() });
        let mut h = MsgHdr::new(K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (n.get(), 1);
        (h, bytes)
    };
    let send = |m: &mut Manager, (h, bytes): (MsgHdr, Vec<u8>)| put_in_parts(m, 2000 + h.inv, h, &bytes, PART_MAX);
    // a batch of one binary put, padded with spaces (still JSON) to `len` bytes of body
    let batch = |key: &str, v: &[u8], len: usize| -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(v);
        let mut body = serde_json::json!({"ops": [{"op": "put", "key": key, "value_b64": b64}]}).to_string().into_bytes();
        assert!(body.len() <= len, "{} > {len}", body.len());
        body.resize(len, b' ');
        body
    };
    let http = |p: &[u8]| -> (u16, serde_json::Value) {
        match result_in(p) {
            Ok(HostReply::HttpResp { head, body }) => (head.status, serde_json::from_slice(&body).unwrap()),
            r => panic!("not an HTTP answer: {r:?}"),
        }
    };
    let get = |m: &mut Manager, port: &mut OpPort, l: &mut OpLoop, key: &str| {
        let call = HostCall::KvGet { ns: b"default".to_vec(), key: key.into() };
        let hd = head("POST", kv::KV_CALL_PATH, &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-now", "1700000000000"), ("x-uno-kv-value-max", "1048576")]);
        let bytes = spark_proto::encode(1, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: spark_proto::head_to_bytes(&call) });
        let mut h = MsgHdr::new(K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (1, 1);
        assert_eq!(m.w.put(&h, &[&bytes]), Ok(true));
        port.pump(l);
        result_in(&take_whole(m)[0].1)
    };
    let value = |len: usize| -> Vec<u8> { (0..len).map(|i| (i * 7 % 251) as u8).collect() };
    let path = "/internal/kv-batch/v1/batch";

    // 1. one value of the plan's largest, the body at the gateway's batch bound: written, read back
    let v = value(kv::VALUE_MAX);
    let f = frame(path, &paid, &batch("big", &v, KV_BATCH_BODY_MAX));
    assert!(f.1.len() > spark_bmsg::CALL_MSG_MAX && f.1.len() <= GUARDIAN_CALL_MAX, "{} bytes", f.1.len());
    send(&mut m, f);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    let (status, body) = http(&out[0].1);
    assert_eq!(status, 200, "{body}");
    assert!(body["versions"][0].as_u64().is_some_and(|v| v > 0), "{body}");
    assert_eq!(get(&mut m, &mut port, &mut l, "big"), Ok(HostReply::Bytes(v.clone())));
    let (bad, dropped) = (port.stats.bad_msgs, port.stats.parts_dropped);

    // 2. one byte over what the port gathers: refused on the first part, no answer, nothing kept
    let probe = frame(path, &paid, &batch("over", &v, KV_BATCH_BODY_MAX));
    let pad = GUARDIAN_CALL_MAX + 1 - probe.1.len();
    let f = frame(path, &paid, &batch("over", &v, KV_BATCH_BODY_MAX + pad));
    assert_eq!(f.1.len(), GUARDIAN_CALL_MAX + 1);
    assert!(!spark_bmsg::part(1, MSG_HDR + f.1.len(), 0, PART_MAX).valid_from_manager());
    let (h, bytes) = f;
    let stream = [&h.to_bytes()[..], &bytes[..]].concat();
    for (off, len) in spark_proto::cont::pieces(stream.len(), PART_MAX) {
        assert_eq!(m.w.put(&spark_bmsg::part(3000, stream.len(), off, len), &[&stream[off..off + len]]), Ok(true));
        port.pump(&mut l);
    }
    port.pump(&mut l);
    assert!(take_whole(&mut m).is_empty());
    assert!(port.stats.bad_msgs > bad && port.stats.parts_dropped == dropped, "the gate refused it");
    assert_eq!(get(&mut m, &mut port, &mut l, "over"), Err(ErrCode::NotFound));

    // 3. a value one byte over the plan's (its base64 is no longer): 413 too-large, nothing kept
    send(&mut m, frame(path, &paid, &batch("over", &value(kv::VALUE_MAX + 1), KV_BATCH_BODY_MAX)));
    port.pump(&mut l);
    let (status, body) = http(&take_whole(&mut m)[0].1);
    assert_eq!((status, body["code"].as_str()), (413, Some("too-large")), "{body}");
    assert_eq!(get(&mut m, &mut port, &mut l, "over"), Err(ErrCode::NotFound));

    // 4. Free's plan (no limits in the head: 64 KiB values): the same 1 MiB batch is 413
    let f = frame(path, &[], &batch("free", &v, KV_BATCH_BODY_MAX));
    send(&mut m, f);
    port.pump(&mut l);
    let (status, body) = http(&take_whole(&mut m)[0].1);
    assert_eq!((status, body["code"].as_str()), (413, Some("too-large")), "{body}");
    assert_eq!(get(&mut m, &mut port, &mut l, "free"), Err(ErrCode::NotFound));

    // and the port serves on: the 1 MiB value is still there
    assert_eq!(get(&mut m, &mut port, &mut l, "big"), Ok(HostReply::Bytes(v)));
    assert!(!port.broken);
}

/// Parts that do not make a message — a gap, a transfer given up, a start over the bound, bytes
/// that are no message once gathered — are dropped and counted; the next message is served.
#[test]
fn parts_that_make_no_message_are_dropped_and_the_port_goes_on() {
    use spark_bmsg::{K_SPACE_CALL, K_SPACE_RESULT, MSG_HDR};
    use spark_proto::{ErrCode, HostCall, HostReply};
    type OpLoop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Manual, OpenPolicy>;
    let ops = Arc::new(DeferredOps::new());
    let clock = Manual(core::sync::atomic::AtomicU64::new(1_700_000_000_000));
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, clock, OpenPolicy, Config::default());
    let (mut b, mut l): (Broker, OpLoop) = Broker::with(|to, from| unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) });
    l.attach_ops(ops.clone());
    let (mut m, mut port) = Manager::with(|to, from| unsafe { OpPort::new(to, from, CAP, ops, thirty_two) });
    b.session(1);
    l.poll();
    b.take();

    let call = |inv: u64, c: &HostCall| -> (MsgHdr, Vec<u8>) {
        let hd = head("POST", kv::KV_CALL_PATH, &[("x-uno-account", "7"), ("x-uno-app", "shop"), ("x-uno-now", "1700000000000")]);
        let bytes = spark_proto::encode(inv, &Frame::GuardianReq { head: hd.to_string().into_bytes(), body: spark_proto::head_to_bytes(c) });
        let mut h = MsgHdr::new(K_SPACE_CALL, bytes.len());
        (h.inv, h.a) = (inv, 1);
        (h, bytes)
    };
    let put = |key: &str, v: &[u8]| HostCall::KvPut { ns: b"default".to_vec(), key: key.into(), value: v.to_vec(), opts: Vec::new() };
    let get = |key: &str| HostCall::KvGet { ns: b"default".to_vec(), key: key.into() };
    let part_of = |xfer: u64, stream: &[u8], off: usize, n: usize| (spark_bmsg::part(xfer, stream.len(), off, n), stream[off..off + n].to_vec());
    let stream_of = |h: MsgHdr, p: &[u8]| {
        let mut s = MsgHdr { len: p.len() as u32, ..h }.to_bytes().to_vec();
        s.extend_from_slice(p);
        s
    };
    let (h, bytes) = call(1, &put("k", &[b'a'; 3000]));
    let s = stream_of(h, &bytes);

    // a gap: the first part, then one that is not the next — the message is over, nothing is answered
    for (ph, pp) in [part_of(9, &s, 0, 1000), part_of(9, &s, 2000, 1000), part_of(9, &s, 1000, 1000)] {
        assert_eq!(m.w.put(&ph, &[&pp]), Ok(true));
    }
    port.pump(&mut l);
    assert!(take_whole(&mut m).is_empty());
    assert_eq!((port.stats.parts_dropped, port.stats.space_calls), (2, 0), "the gap, and the stray part after it");
    // given up by the manager: the word for it, or simply another message in between
    let (ph, pp) = part_of(10, &s, 0, 1000);
    assert_eq!(m.w.put(&ph, &[&pp]), Ok(true));
    assert_eq!(m.w.put(&spark_bmsg::part_abort(10), &[]), Ok(true));
    let (ph, pp) = part_of(11, &s, 0, 1000);
    assert_eq!(m.w.put(&ph, &[&pp]), Ok(true));
    let (gh, gb) = call(2, &get("k"));
    assert_eq!(m.w.put(&gh, &[&gb]), Ok(true));
    let (ph, pp) = part_of(11, &s, 1000, 1000);
    assert_eq!(m.w.put(&ph, &[&pp]), Ok(true), "the rest of the message the whole one interrupted");
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert_eq!((out.len(), out[0].0.inv, result_in(&out[0].1)), (1, 2, Err(ErrCode::NotFound)), "only the whole message is served: the put never happened");
    assert_eq!(port.stats.parts_dropped, 5);
    // a part of another transfer in the middle: nobody's, the open one goes on; a new start replaces it
    let (ph, pp) = part_of(12, &s, 0, 1000);
    assert_eq!(m.w.put(&ph, &[&pp]), Ok(true));
    let (ph, pp) = part_of(13, &s, 1000, 1000);
    assert_eq!(m.w.put(&ph, &[&pp]), Ok(true));
    let bad = port.stats.bad_msgs;
    port.pump(&mut l);
    assert_eq!(port.stats.bad_msgs, bad + 1);
    put_in_parts(&mut m, 14, h, &bytes, 1000);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert!(matches!(result_in(&out[0].1), Ok(HostReply::Int(_))), "the message that started over is whole");
    assert_eq!((out.len(), port.stats.parts_dropped, port.stats.parts_in), (1, 6, 1));
    // over the bound: the gate refuses the part itself, nothing is kept
    let over = spark_bmsg::part(15, MSG_HDR + spark_bmsg::GUARDIAN_CALL_MAX + 1, 0, 1000);
    assert!(!over.valid_from_manager());
    assert_eq!(m.w.put(&over, &[&[0u8; 1000]]), Ok(true));
    port.pump(&mut l);
    assert_eq!(port.stats.bad_msgs, bad + 2);
    // gathered, but no message: the wrong kind for this ring, a length that is not the payload's
    put_in_parts(&mut m, 16, MsgHdr::new(K_SPACE_RESULT, 0), &bytes, 1000);
    let mut lie = stream_of(h, &bytes);
    lie[4..8].copy_from_slice(&(bytes.len() as u32 + 1).to_le_bytes());
    for (off, n) in spark_proto::cont::pieces(lie.len(), 1000) {
        assert_eq!(m.w.put(&spark_bmsg::part(17, lie.len(), off, n), &[&lie[off..off + n]]), Ok(true));
    }
    port.pump(&mut l);
    assert!(take_whole(&mut m).is_empty());
    assert_eq!(port.stats.parts_dropped, 8);
    // gathered into a call that is not a request: answered `BadArg`, exactly as one that came whole
    put_in_parts(&mut m, 18, h, b"not a frame", 5);
    port.pump(&mut l);
    let out = take_whole(&mut m);
    assert_eq!((out.len(), out[0].0.kind, out[0].0.inv, out[0].0.a, result_in(&out[0].1)), (1, K_SPACE_RESULT, 1, 1, Err(ErrCode::BadArg)));
    // and the port serves on
    let (gh, gb) = call(3, &get("k"));
    assert_eq!(m.w.put(&gh, &[&gb]), Ok(true));
    port.pump(&mut l);
    assert_eq!(result_in(&take_whole(&mut m)[0].1), Ok(HostReply::Bytes(vec![b'a'; 3000])));
    assert!(!port.broken);
}

/// Data link in parts (`parts`): a gateway that lies about its parts is refused
/// before the guardian keeps its bytes — a `total` over the plan's value + 64 KiB on the first
/// part (nothing reserved), a gap, a repeat, a `total` that changed (what was gathered is freed,
/// the rest of that request's parts are nobody's: no second answer), more requests at once than
/// `parts::OPEN_MAX`. A new first part replaces a half-gathered request, `total` 0 gives it up, the
/// session's end frees everything. The `Hello` says `caps=parts`.
#[test]
fn a_lying_gateways_parts_are_refused_before_anything_is_kept() {
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    let hello = b.take();
    assert!(hello.iter().any(|(_, _, f)| matches!(f, Some((0, Frame::Hello { system, .. })) if String::from_utf8_lossy(system).contains(spark_proto::CAP_PARTS))));
    let kvh = |vmax: &str| head("PUT", "/internal/kv/default/k", &[("x-uno-account", "7"), ("x-uno-now", "1792000000000"), ("x-uno-kv-value-max", vmax)]);
    let part = |b: &mut Broker, id: u64, h: Option<Value>, total: u64, offset: u64, n: usize| {
        b.frame(id, Frame::GuardianPart { head: h.map(|h| h.to_string().into_bytes()).unwrap_or_default(), total, offset, data: vec![7; n] })
    };
    let turn = |b: &mut Broker, l: &mut Loop| -> Vec<(u64, u16)> {
        l.poll();
        answers(&b.take()).into_iter().map(|(id, st, _, _)| (id, st)).collect()
    };
    let paid = "1048576";
    let bound = (1u64 << 20) + (64 << 10);

    // over the bound on the first part: 413, nothing reserved; the rest of it is nobody's
    part(&mut b, 1, Some(kvh("1000")), 1000 + (64 << 10) + 1, 0, 100);
    assert_eq!(turn(&mut b, &mut l), [(1, 413)]);
    assert_eq!(l.gathering(), (0, 0));
    part(&mut b, 1, None, 1000 + (64 << 10) + 1, 100, 100);
    assert_eq!(turn(&mut b, &mut l), []);
    part(&mut b, 2, Some(kvh(paid)), bound + 1, 0, 100);
    part(&mut b, 3, Some(kvh(paid)), u64::MAX, 0, 100);
    // a plan over the node's 1 MiB is held to the node's
    part(&mut b, 4, Some(kvh("4194304")), bound + 1, 0, 100);
    // not KV: one message is the bound
    part(&mut b, 5, Some(head("POST", "/internal/space/s/op", &[("x-uno-account", "7")])), spark_proto::DATA_FRAME_MAX as u64 + 1, 0, 100);
    assert_eq!(turn(&mut b, &mut l), [(2, 413), (3, 413), (4, 413), (5, 413)]);
    assert_eq!(l.gathering(), (0, 0));

    // a gap, a repeat, a changed total: 400 and freed
    part(&mut b, 6, Some(kvh(paid)), 300_000, 0, 1000);
    assert_eq!(turn(&mut b, &mut l), []);
    assert!(l.gathering().0 == 1 && l.gathering().1 >= 300_000);
    part(&mut b, 6, None, 300_000, 2000, 1000);
    assert_eq!(turn(&mut b, &mut l), [(6, 400)]);
    assert_eq!(l.gathering(), (0, 0));
    part(&mut b, 6, None, 300_000, 1000, 1000);
    assert_eq!(turn(&mut b, &mut l), [], "the rest of a refused request is nobody's");
    part(&mut b, 7, Some(kvh(paid)), 300_000, 0, 1000);
    part(&mut b, 7, None, 300_000, 1000, 1000);
    part(&mut b, 7, None, 300_000, 1000, 1000);
    part(&mut b, 8, Some(kvh(paid)), 300_000, 0, 1000);
    part(&mut b, 8, None, 300_001, 1000, 1000);
    part(&mut b, 9, Some(kvh(paid)), 300_000, 0, 1000);
    part(&mut b, 9, None, 300_000, 1000, 299_001);
    assert_eq!(turn(&mut b, &mut l), [(7, 400), (8, 400), (9, 400)], "a repeat, a changed total, past the end");
    assert_eq!(l.gathering(), (0, 0));

    // more at once than OPEN_MAX: 503 for the one too many, the others go on
    for id in 10..10 + parts::OPEN_MAX as u64 {
        part(&mut b, id, Some(kvh(paid)), 300_000, 0, 1000);
    }
    part(&mut b, 20, Some(kvh(paid)), 300_000, 0, 1000);
    assert_eq!(turn(&mut b, &mut l), [(20, 503)]);
    assert_eq!(l.gathering().0, parts::OPEN_MAX);
    // a new first part replaces the half-gathered one of its id; total 0 gives it up
    part(&mut b, 10, Some(kvh(paid)), 200_000, 0, 1000);
    assert_eq!((turn(&mut b, &mut l), l.gathering().0), (vec![], parts::OPEN_MAX));
    part(&mut b, 10, None, 0, 0, 0);
    assert_eq!((turn(&mut b, &mut l), l.gathering().0), (vec![], parts::OPEN_MAX - 1));
    // the session's end frees it all
    b.session(2);
    l.poll();
    b.take();
    assert_eq!(l.gathering(), (0, 0));
    part(&mut b, 11, None, 300_000, 1000, 1000);
    assert_eq!(turn(&mut b, &mut l), []);
    assert_eq!(l.stats.parts_refused, 10);
}

/// The answer's side: [`parts::link_frames`] keeps an answer that fits one message as it is and
/// cuts a larger `GuardianResp` into parts that each fit, the head on the first; a larger frame
/// of any other kind is not sent at all. `x-uno-parts` lets an answer be as large as it says, up to
/// `parts::ANSWER_MAX`.
#[test]
fn an_answer_goes_in_parts_only_when_it_must_and_the_gateway_takes_them() {
    let small = Frame::GuardianResp { head: resp_head(200, &[]), body: vec![1; 1000] };
    assert_eq!(parts::link_frames(9, &small), [small.clone()]);
    let body: Vec<u8> = (0..(1usize << 20) + 5).map(|i| i as u8).collect();
    let big = Frame::GuardianResp { head: resp_head(200, &[("x-kv-version".into(), "3".into())]), body: body.clone() };
    let p = parts::link_frames(9, &big);
    assert_eq!(p.len(), 5);
    let mut got = Vec::new();
    for (i, f) in p.iter().enumerate() {
        assert!(spark_proto::encode(9, f).len() <= DATA_MSG_MAX);
        let Frame::GuardianPart { head, total, offset, data } = f else { panic!() };
        assert_eq!((*total, *offset as usize, head.is_empty()), (body.len() as u64, got.len(), i > 0));
        got.extend_from_slice(data);
    }
    assert!(got == body);
    assert!(parts::link_frames(9, &Frame::Repl { conn: 1, data: vec![0; 1 << 20] }).is_empty());
    let req = |v: Option<&str>| Request { method: "GET".into(), path: "/".into(), query: String::new(), headers: v.map(|v| vec![(spark_proto::PARTS_HEADER.to_string(), v.to_string())]).unwrap_or_default(), body: Vec::new() };
    assert_eq!(parts::answer_room(&req(None)), None);
    assert_eq!(parts::answer_room(&req(Some("1048576"))), Some(1 << 20));
    assert_eq!(parts::answer_room(&req(Some("99999999999"))), Some(parts::ANSWER_MAX));
    assert_eq!(parts::answer_room(&req(Some("lots"))), None);
}

/// Space owners on the node: the owners of spaces made before owners were recorded, over the data link
/// (the gateway's line) — listed, assigned once, said on the console; never over a cell's route.
#[test]
fn the_node_assigns_an_owner_once_over_the_data_link_and_never_over_the_local_route() {
    use uno_guardian_core::engine::{Draft, Step};
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, OpenPolicy, Config::default());
    let svc = Service::new(g, vp());
    let def = json!({"tables": {"tasks": {}}, "policy": ""});
    svc.guardian.commit("todo:old", |_| Ok(Step::Write(Draft { id: String::new(), by: "fn:7:todo".into(), op: "genesis".into(), args: def.clone(), diff: vec![], blobs: vec![] }))).unwrap();
    let req = |method: &str, path: &str, query: &str, body: Value| Request { method: method.into(), path: path.into(), query: query.into(), headers: vec![], body: if body.is_null() { vec![] } else { body.to_string().into_bytes() } };
    let list = svc.handle(&req("GET", "/internal/owners", "", Value::Null));
    assert_eq!(list.status, 200);
    assert_eq!((list.json_body()["spaces"][0]["space"].as_str(), list.json_body()["spaces"][0]["creator"].as_u64()), (Some("todo:old"), Some(7)));
    assert!(svc.take_audit().is_empty(), "a listing is not an assignment");
    // A cell cannot reach it: the node-local route serves space calls only.
    let body = json!({"space": "todo:old", "owner": 8});
    assert_eq!(svc.handle_local(&req("POST", "/internal/owners", "", body.clone())).status, 404);
    assert_eq!(svc.guardian.meta("todo:old").unwrap().unwrap().owner, None);
    // The gateway's line: once, then idempotent, never replaced.
    let r = svc.handle(&req("POST", "/internal/owners", "", json!({"space": "todo:old", "owner": 7, "by": "release"})));
    assert_eq!((r.status, r.json_body()["already"].as_bool()), (200, Some(false)), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(svc.take_audit(), vec!["owners: todo:old → account 7 (journal pos 1, by release)".to_string()]);
    assert_eq!(svc.handle(&req("POST", "/internal/owners", "", json!({"space": "todo:old", "owner": 7}))).json_body()["already"], json!(true));
    assert!(svc.take_audit().is_empty(), "nothing new: no line");
    let r = svc.handle(&req("POST", "/internal/owners", "", body));
    assert_eq!(r.status, 409);
    assert_eq!(svc.take_audit(), vec!["owners: refused 409 owner_set".to_string()]);
    assert_eq!(svc.guardian.meta("todo:old").unwrap().unwrap().owner, Some(7));
    // Account 7's function reaches it now.
    let head = Request { method: "GET".into(), path: "/internal/space/todo:old/head".into(), query: String::new(), headers: vouched(7, "todo", "read:todo"), body: vec![] };
    assert_eq!(svc.handle(&head).status, 200);
    assert_eq!(svc.guardian.verify("todo:old").unwrap()["ok"], json!(true));
}

/// Review 11.11, MEDIUM-3: answers the broker has not taken yet are never dropped. Twenty 1 MiB
/// reads in parts (20 MiB of answers) against [`OUTBOX_MAX`] (8 MiB) and a 2 MiB ring the broker
/// does not drain: the loop stops reading requests until it has room, then answers every one,
/// whole and in order.
#[test]
fn a_slow_broker_holds_the_requests_back_and_loses_no_answer() {
    use uno_guardian_core::kv::KvWrite;
    let (mut b, mut l) = Broker::new();
    b.session(1);
    l.poll();
    b.take();
    let paid = kv::limits(&Request { method: "PUT".into(), path: "/".into(), query: String::new(), headers: vec![("x-uno-kv-value-max".into(), "1048576".into())], body: Vec::new() });
    let g = &l.service.guardian;
    g.kv_create_ns(7, "default", "app:shop", &paid).unwrap();
    let big: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
    g.kv_write(7, "default", "big", KvWrite::Put { value: &big, ttl: None, if_version: None }, "", "app:shop", &paid).unwrap();
    let h = [("x-uno-account", "7"), ("x-uno-parts", "1048576")];
    const N: u64 = 20;
    for id in 1..=N {
        b.req(id, head("GET", "/internal/kv/default/big", &h), b"");
    }
    let mut out = Vec::new();
    let mut idle = 0;
    for _ in 0..200 {
        l.poll();
        assert!(l.outbox_bytes <= OUTBOX_MAX + (2 << 20), "the outbox stays near its bound: {}", l.outbox_bytes);
        // what the broker takes in a turn: one ring's worth at most
        let took = b.take();
        idle = if took.is_empty() { idle + 1 } else { 0 };
        out.extend(took);
        if idle == 2 {
            break;
        }
    }
    let got = answers(&out);
    assert!(l.stats.held_back > 0, "the broker was slow enough to hold the loop back");
    assert_eq!(got.iter().map(|a| a.0).collect::<Vec<_>>(), (1..=N).collect::<Vec<_>>(), "every answer, in order");
    assert!(got.iter().all(|a| a.1 == 200 && a.2 == big), "each whole");
    assert_eq!(l.outbox_bytes, 0);
}

/// Review 11.11, LOW-11: a write that went in keeps its 2xx when its answer does not fit the
/// data link (a `503` has the client retry it — applied twice without an id); a read still hears
/// "ask for less".
#[test]
fn a_write_whose_answer_does_not_fit_stays_done() {
    let (_b, l) = Broker::new();
    let big = |_: &Service<_, _, _, _, _>, _: &Request| Response { status: 201, headers: vec![("content-type".into(), "application/json".into()), ("x-uno-version".into(), "42".into())], body: vec![b'x'; 64 << 10] };
    let max = 4096;
    let put = head("POST", "/internal/space/bank:main/op", &[("x-uno-now", "1792000000000")]).to_string().into_bytes();
    let (_, f) = l.service.answer_with(1, &put, Vec::new(), max, false, big);
    assert!(spark_proto::encode(1, &f).len() <= max);
    let (st, body) = status_of(&f);
    assert_eq!((st, &body["ok"], &body["truncated"]), (201, &json!(true), &json!(true)), "{body}");
    let Frame::GuardianResp { head: rh, .. } = &f else { unreachable!() };
    assert!(String::from_utf8_lossy(rh).contains("x-uno-version"), "the write's headers stay");
    let get = head("GET", "/internal/kv/default/k", &[("x-uno-now", "1792000000000")]).to_string().into_bytes();
    let (_, f) = l.service.answer_with(2, &get, Vec::new(), max, false, big);
    assert_eq!(status_of(&f).0, 503);
    // a refused write is not a write that went in
    let refused = |_: &Service<_, _, _, _, _>, _: &Request| Response { status: 409, headers: Vec::new(), body: vec![b'x'; 64 << 10] };
    let (_, f) = l.service.answer_with(3, &put, Vec::new(), max, false, refused);
    assert_eq!(status_of(&f).0, 503);
}

/// Review 11.11, HIGH-1: a node at its data ceiling refuses growth with `507 storage_full` and
/// keeps serving — reads, deletes, and writes again once there is room; a KV move (`import`) is
/// refused already at [`kv::IMPORT_FILL_MAX`]; a KV space's journal keeps [`HISTORY_KV`] entries.
#[test]
fn a_node_at_its_ceiling_refuses_growth_and_goes_on() {
    use uno_guardian_core::engine::HISTORY_KV;
    use uno_guardian_core::kv::{IMPORT_FILL_MAX, KvImportItem, KvWrite};
    use uno_guardian_core::Limits;
    let mut store = MemStore::new();
    store.set_limits(Limits { heap: 400_000, seed_copy: false, snapshot: 0 });
    let g = Guardian::new(store, NoRunner, NoRunner, Fixed, vp(), Config::default());
    let lim = kv::limits(&Request { method: "PUT".into(), path: "/".into(), query: String::new(), headers: vec![("x-uno-kv-value-max".into(), "1048576".into()), ("x-uno-kv-bytes".into(), "1073741824".into())], body: Vec::new() });
    g.kv_create_ns(7, "default", "app:shop", &lim).unwrap();
    assert_eq!(g.window_of("kv:7"), HISTORY_KV.min(g.window()));
    assert_eq!(g.window_of("bank:main"), g.window());
    let put = |key: &str, n: usize| g.kv_write(7, "default", key, KvWrite::Put { value: &vec![1; n], ttl: None, if_version: None }, "", "app:shop", &lim);
    let mut n = 0;
    let e = loop {
        match put(&format!("k{n}"), 1000) {
            Ok(_) => n += 1,
            Err(e) => break e,
        }
        assert!(n < 1000, "never refused");
    };
    assert_eq!((e.status, e.code.as_str()), (507, "storage_full"), "{e:?}");
    assert!(n > 100, "{n} keys of 1 KB in 400 KB");
    let f = g.store.fill().unwrap();
    assert!(f.permille() >= IMPORT_FILL_MAX, "{}‰", f.permille());
    // reads go on; a write that does not grow goes in; a delete makes room for the next
    assert_eq!(g.kv_get(7, "default", "k0").unwrap().unwrap().value, vec![1; 1000]);
    put("k1", 900).unwrap();
    g.kv_write(7, "default", "k0", KvWrite::Delete, "", "app:shop", &lim).unwrap();
    g.kv_write(7, "default", "k2", KvWrite::Delete, "", "app:shop", &lim).unwrap();
    put("again", 500).unwrap();
    // a move here is refused: the account stays on the gateway; the store is open all along
    let items = [KvImportItem::Put { key: "a".into(), value: vec![2; 10], version: 5, expires_at: None }];
    let e = g.kv_import(8, "default", &items, None, "gw").unwrap_err();
    assert_eq!(e.status, 507, "{e:?}");
    // the KV space's journal: a window of HISTORY_KV entries (a step of trimming over it at most)
    let held = g.store.scan("s/kv:7/j/").unwrap().len() as u64;
    assert!(held <= HISTORY_KV + uno_guardian_core::engine::TRIM_STEP, "{held} entries held");
}

/// Run 103: an app writing env.KV on a node at its data ceiling gets `LIMIT` (as over the plan's
/// quota) on the node's own route — a host call and `env.KV.batch` — not `INTERNAL`; the
/// gateway's route keeps the guardian's `507 storage_full` for `LinkKv` to read as `LIMIT`.
/// `503` (a strict copy behind) stays `UNAVAILABLE`, a retry.
#[test]
fn a_full_node_is_a_limit_to_the_app_on_every_route() {
    use spark_proto::{ErrCode, HostCall, HostReply, HostResult};
    use uno_guardian_core::kv::KvWrite;
    use uno_guardian_core::Limits;
    let mut store = MemStore::new();
    store.set_limits(Limits { heap: 400_000, seed_copy: false, snapshot: 0 });
    let g = Guardian::new(store, NoRunner, NoRunner, Fixed, vp(), Config::default());
    let svc = Service::new(g, vp());
    let lim = kv::limits(&Request { method: "PUT".into(), path: "/".into(), query: String::new(), headers: vec![("x-uno-kv-bytes".into(), "1073741824".into())], body: Vec::new() });
    svc.guardian.kv_create_ns(7, "default", "app:shop", &lim).unwrap();
    let mut n = 0;
    while svc.guardian.kv_write(7, "default", &format!("k{n}"), KvWrite::Put { value: &[1; 1000], ttl: None, if_version: None }, "", "app:shop", &lim).is_ok() {
        n += 1;
        assert!(n < 1000, "never refused");
    }
    let hdrs = |extra: &[(&str, &str)]| {
        let mut h: Vec<(String, String)> = vec![("x-uno-account".into(), "7".into()), ("x-uno-app".into(), "shop".into()), ("x-uno-kv-bytes".into(), "1073741824".into())];
        h.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        h
    };
    let call = |c: HostCall| -> HostResult {
        let a = svc.kv_call(&Request { method: "POST".into(), path: kv::KV_CALL_PATH.into(), query: String::new(), headers: hdrs(&[]), body: spark_proto::head_to_bytes(&c) });
        spark_proto::head_from_bytes(&a.body).unwrap()
    };
    let ns = || b"default".to_vec();
    assert_eq!(call(HostCall::KvPut { ns: ns(), key: b"more".to_vec(), value: vec![1; 1000], opts: Vec::new() }), Err(ErrCode::Limit));
    // small keys still fit for a while; the first one that does not is a limit too
    let e = (0..10_000).map(|i| call(HostCall::KvIncr { ns: ns(), key: format!("c{i}").into_bytes(), delta: 1 })).find(Result::is_err);
    assert_eq!(e, Some(Err(ErrCode::Limit)));
    // reads go on
    assert_eq!(call(HostCall::KvGet { ns: ns(), key: b"k0".to_vec() }), Ok(HostReply::Bytes(vec![1; 1000])));
    // env.KV.batch: the gateway's words for a limit
    let body = json!({"ops": [{"op": "put", "key": "b", "value": "x".repeat(1000)}]}).to_string().into_bytes();
    let a = svc.kv_batch_call(&Request { method: "POST".into(), path: format!("{}/v1/batch", kv::KV_BATCH_PATH), query: String::new(), headers: hdrs(&[]), body }, "/v1/batch");
    let Ok(HostReply::HttpResp { head, body }) = spark_proto::head_from_bytes::<HostResult>(&a.body).unwrap() else { panic!("not an HTTP answer") };
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!((head.status, v["code"].as_str()), (429, Some("limit")), "{v}");
    // the gateway's route: the guardian's own status, which `LinkKv` reads as LIMIT
    let a = svc.kv_route(&Request { method: "PUT".into(), path: "/internal/kv/default/more".into(), query: String::new(), headers: hdrs(&[]), body: vec![1; 1000] });
    let v: Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!((a.status, v["error"].as_str()), (507, Some("storage_full")), "{v}");
    // the mapping itself
    assert_eq!(kv::err_code(&uno_guardian_core::ApiError::new(507, "storage_full", "full")), ErrCode::Limit);
    assert_eq!(kv::err_code(&uno_guardian_core::ApiError::new(503, "copy_unavailable", "behind")), ErrCode::Unavailable);
    // run 87: a moment's 503 of env.KV.batch says so (retry in 1 s, Retry-After: 1), never
    // «cannot do it atomically» — the node's KV always has the batch
    let (st, v) = kv::batch_refusal(ErrCode::Unavailable, "env.KV.batch");
    let msg = v["message"].as_str().unwrap();
    assert!(st == 503 && msg.contains("data copy is catching up") && msg.contains("retry in 1 s") && !msg.contains("atomically"), "{v}");
    let Ok(HostReply::HttpResp { head, .. }) = spark_proto::head_from_bytes::<HostResult>(&kv::batch_answer(st, v).body).unwrap() else { panic!() };
    assert!(head.headers.iter().any(|(k, v)| k == "retry-after" && v == "1"), "{:?}", head.headers);
}

/// Run 103 after `spark/full-node-free`: on a node at its data ceiling an app can still delete —
/// a small key of its KV over the node's own route (whose delete adds more bookkeeping than the
/// key gives back), and its timers' record — while a new timers record is a `LIMIT`, as a KV write
/// is (the manager answers the app 429 `limit`, not 503 «try again»).
#[test]
fn a_full_node_takes_deletes_and_refuses_new_timers_as_a_limit() {
    use spark_proto::{ErrCode, HostCall, HostReply, HostResult};
    use uno_guardian_core::kv::KvWrite;
    use uno_guardian_core::Limits;
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, vp(), Config::default());
    let mut svc = Service::new(g, vp());
    let lim = kv::limits(&Request { method: "PUT".into(), path: "/".into(), query: String::new(), headers: vec![("x-uno-kv-bytes".into(), "1073741824".into())], body: Vec::new() });
    let hdrs = |app: &str| -> Vec<(String, String)> { vec![("x-uno-account".into(), "7".into()), ("x-uno-app".into(), app.into()), ("x-uno-now".into(), "1700000000000".into()), ("x-uno-kv-bytes".into(), "1073741824".into())] };
    let rec = |svc: &Service<MemStore, NoRunner, NoRunner, Fixed, _>, method: &str, app: &str, body: &[u8]| -> HostResult {
        let a = svc.timers_rec(&Request { method: method.into(), path: kv::TIMERS_REC_PATH.into(), query: String::new(), headers: hdrs(app), body: body.to_vec() });
        spark_proto::head_from_bytes(&a.body).unwrap()
    };
    let call = |svc: &Service<MemStore, NoRunner, NoRunner, Fixed, _>, c: HostCall| -> HostResult {
        let a = svc.kv_call(&Request { method: "POST".into(), path: kv::KV_CALL_PATH.into(), query: String::new(), headers: hdrs("shop"), body: spark_proto::head_to_bytes(&c) });
        spark_proto::head_from_bytes(&a.body).unwrap()
    };
    assert_eq!(rec(&svc, "PUT", "bot", br#"{"account":7,"timers":[{"next_ms":5}]}"#), Ok(HostReply::Unit));
    assert!(call(&svc, HostCall::KvPut { ns: b"default".to_vec(), key: b"edge".to_vec(), value: b"from the edge".to_vec(), opts: Vec::new() }).is_ok());
    svc.guardian.kv_create_ns(8, "default", "app:other", &lim).unwrap();
    for i in 0..300 {
        svc.guardian.kv_write(8, "default", &format!("k{i}"), KvWrite::Put { value: &[1; 1000], ttl: None, if_version: None }, "", "app:other", &lim).unwrap();
    }
    let now = svc.guardian.store.fill().unwrap().now;
    svc.guardian.store.set_limits(Limits { heap: now.heap(false), seed_copy: false, snapshot: 0 });
    // full: a new timer (a new record) is a limit, as a KV write is
    assert_eq!(rec(&svc, "PUT", "shop", br#"{"account":7,"timers":[{"next_ms":9}]}"#), Err(ErrCode::Limit));
    assert_eq!(call(&svc, HostCall::KvPut { ns: b"default".to_vec(), key: b"more".to_vec(), value: b"x".to_vec(), opts: Vec::new() }), Err(ErrCode::Limit));
    // deletes go in: the small key, the timers' record
    let d = call(&svc, HostCall::KvDelete { ns: b"default".to_vec(), key: b"edge".to_vec() });
    assert!(d.is_ok(), "{d:?}");
    let got = call(&svc, HostCall::KvGet { ns: b"default".to_vec(), key: b"edge".to_vec() });
    assert!(matches!(got, Ok(HostReply::Unit) | Err(ErrCode::NotFound)), "{got:?}");
    assert_eq!(rec(&svc, "DELETE", "bot", b""), Ok(HostReply::Unit));
    assert_eq!(rec(&svc, "GET", "bot", b""), Err(ErrCode::NotFound));
    assert!(svc.guardian.store.fill().unwrap().now.heap(false) < now.heap(false), "the view shrank");
}

/// Review 11.11, LOW-7 and LOW-8: a function reaches no other account's KV space, not even one
/// not created yet; nobody writes the node's own namespaces through an op.
#[test]
fn a_function_reaches_no_other_accounts_kv_space_even_before_it_exists() {
    let g = Guardian::new(MemStore::new(), NoRunner, NoRunner, Fixed, vp(), Config::default());
    let r = |space: &str, ns: &str| Request {
        method: "POST".into(),
        path: format!("/v1/spaces/{space}/op"),
        query: String::new(),
        headers: vec![("authorization".into(), format!("Bearer {}", vt(7, "shop", space, "op")))],
        body: json!({"op": "put", "args": {"ns": ns, "key": "k", "value": "v"}, "id": "i-1"}).to_string().into_bytes(),
    };
    assert_eq!(g.handle_vouched(&r("kv:8", "default"), 7).status, 403);
    assert!(g.store.scan("s/kv:8/").unwrap().is_empty(), "nothing written to account 8's space");
    assert_eq!(g.handle_vouched(&r("kv:7", "default"), 7).status, 200);
    let a = g.handle_vouched(&r("kv:7", "_uno_timers"), 7);
    assert_eq!(a.status, 400, "{}", String::from_utf8_lossy(&a.body));
}
