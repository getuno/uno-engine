// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Parallel fetch on the runtime side (docs/PARALLEL_FETCH_PLAN.md, option C, test plan item 2):
//! `handle` starts a request in the gateway, `poll`/`block` collect answers with `FetchWait`.
//! The gateway is a scripted `HostIo`; time is a per-thread fake clock (1 tick = 1 ns) that the
//! script advances when it "waits".

extern crate std;

use super::wasi::http::{outgoing_handler, types as ht};
use super::wasi::io::poll::{Host as _, HostPollable};
use super::{FutureIncomingResponse, OutgoingRequest, Pollable};
use crate::host::{Clock, HostIo, Invocation, Request};
use crate::vfs::Bundle;
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use ht::{ErrorCode, Scheme};
use spark_proto::{ErrCode, HostCall, HostReply, HostResult, InvokeLimits, Outcome, RespHead};
use std::cell::Cell;
use std::sync::Mutex;
use wasmtime::component::Resource;

std::thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
}

fn now() -> u64 {
    NOW.with(|n| n.get())
}

fn advance_ms(ms: u64) {
    NOW.with(|n| n.set(n.get() + ms * 1_000_000));
}

type Script = Box<dyn FnMut(&HostCall, u64) -> HostResult + Send>;

/// Records every call (with the wall budget it was given) and answers from the script.
struct Gw {
    calls: Arc<Mutex<Vec<HostCall>>>,
    script: Script,
}

impl HostIo for Gw {
    fn call(&mut self, call: HostCall, wall_left_us: u64) -> HostResult {
        let r = (self.script)(&call, wall_left_us);
        self.calls.lock().unwrap().push(call);
        r
    }
    fn log(&mut self, _: u8, _: &[u8]) {}
    fn wait(&mut self, us: u64) {
        NOW.with(|n| n.set(n.get() + us * 1000));
    }
}

const WALL_MS: u64 = 30_000;

fn inv(script: Script) -> (Invocation, Arc<Mutex<Vec<HostCall>>>) {
    NOW.with(|n| n.set(0));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let req = Request { head: Vec::new(), body: Vec::new(), seed: [0; 32], realtime_ns: 0, env: Vec::new() };
    let lim = InvokeLimits { cpu_us: 10_000, wall_us: WALL_MS * 1000, mem_bytes: 64 << 20 };
    let clock = Clock { now, ticks_per_sec: 1_000_000_000 };
    let io = Gw { calls: calls.clone(), script };
    (Invocation::new(Box::new(io), clock, lim, req, Arc::new(Bundle::empty())), calls)
}

fn names(calls: &Mutex<Vec<HostCall>>) -> Vec<String> {
    calls
        .lock()
        .unwrap()
        .iter()
        .map(|c| match c {
            HostCall::FetchStart { head, .. } => alloc::format!("start {}", head.url),
            HostCall::HttpFetch { head, .. } => alloc::format!("fetch {}", head.url),
            HostCall::FetchWait { ids, timeout_ms } => alloc::format!("wait {ids:?} {timeout_ms}"),
            HostCall::FetchDrop { id } => alloc::format!("drop {id}"),
            other => alloc::format!("{other:?}"),
        })
        .collect()
}

fn request(i: &mut Invocation, path: &str, headers: Vec<(String, Vec<u8>)>) -> Resource<OutgoingRequest> {
    let h = ht::HostFields::from_list(i, headers).unwrap().unwrap();
    let r = ht::HostOutgoingRequest::new(i, h).unwrap();
    let b = |r: &Resource<OutgoingRequest>| Resource::<OutgoingRequest>::new_borrow(r.rep());
    ht::HostOutgoingRequest::set_scheme(i, b(&r), Some(Scheme::Http)).unwrap().unwrap();
    ht::HostOutgoingRequest::set_authority(i, b(&r), Some("a.example".into())).unwrap().unwrap();
    ht::HostOutgoingRequest::set_path_with_query(i, b(&r), Some(path.into())).unwrap().unwrap();
    r
}

fn handle(i: &mut Invocation, path: &str) -> Resource<FutureIncomingResponse> {
    let r = request(i, path, vec![]);
    outgoing_handler::Host::handle(i, r, None).unwrap().unwrap()
}

fn sub(i: &mut Invocation, f: &Resource<FutureIncomingResponse>) -> Resource<Pollable> {
    ht::HostFutureIncomingResponse::subscribe(i, Resource::new_borrow(f.rep())).unwrap()
}

fn same(p: &Resource<Pollable>) -> Resource<Pollable> {
    Resource::new_borrow(p.rep())
}

/// `future-incoming-response.get`: `None` while pending, else the status or the error (its
/// `Debug` form: the generated `error-code` has no `PartialEq`).
fn get(i: &mut Invocation, f: &Resource<FutureIncomingResponse>) -> Option<Result<u16, String>> {
    let r = ht::HostFutureIncomingResponse::get(i, Resource::new_borrow(f.rep())).unwrap()?;
    Some(r.unwrap().map(|resp| ht::HostIncomingResponse::status(i, resp).unwrap()).map_err(|e: ErrorCode| alloc::format!("{e:?}")))
}

fn ok(status: u16, body: &[u8]) -> Result<(RespHead, Vec<u8>), ErrCode> {
    Ok((RespHead { status, headers: vec![("content-type".into(), "text/plain".into())] }, body.to_vec()))
}

/// A gateway that starts requests (ids from 1) and finishes them in the order `order` gives,
/// taking `ms` for each.
fn gateway(order: Vec<u32>, ms: u64) -> Script {
    let mut next = 0u32;
    let mut order = order.into_iter();
    Box::new(move |c, _| match c {
        HostCall::FetchStart { .. } => {
            next += 1;
            Ok(HostReply::Int(next as i64))
        }
        HostCall::FetchWait { ids, .. } => {
            let id = order.next().expect("a wait the script did not plan");
            assert!(ids.contains(&id), "asked for {ids:?}, finishing {id}");
            advance_ms(ms);
            Ok(HostReply::FetchDone { id, result: ok(200 + id as u16, b"body") })
        }
        HostCall::FetchDrop { .. } => Ok(HostReply::Unit),
        other => panic!("unexpected call {other:?}"),
    })
}

/// Two requests are both started before either is waited for; `poll` returns the one that
/// finished first and leaves the other pending, `ready` follows.
#[test]
fn poll_returns_the_first_done_and_leaves_the_other_pending() {
    let (mut i, calls) = inv(gateway(vec![2, 1], 300));
    let a = handle(&mut i, "/a");
    let b = handle(&mut i, "/b");
    assert_eq!(names(&calls), ["start http://a.example/a", "start http://a.example/b"], "both started at handle, nothing waited");
    assert_eq!(get(&mut i, &a), None, "pending: get is none");
    let (pa, pb) = (sub(&mut i, &a), sub(&mut i, &b));
    assert!(!HostPollable::ready(&mut i, same(&pa)).unwrap());
    assert!(!HostPollable::ready(&mut i, same(&pb)).unwrap());
    let got = i.poll(vec![same(&pa), same(&pb)]).unwrap();
    assert_eq!(got, [1], "b (index 1) finished first");
    assert!(HostPollable::ready(&mut i, same(&pb)).unwrap());
    assert!(!HostPollable::ready(&mut i, same(&pa)).unwrap(), "a is still pending");
    assert_eq!(get(&mut i, &b), Some(Ok(202)));
    // A consumed future counts as ready (its `get` answers at once): no wait for it.
    assert_eq!(i.poll(vec![same(&pa), same(&pb)]).unwrap(), [1]);
    assert_eq!(i.poll(vec![same(&pa)]).unwrap(), [0]);
    assert_eq!(get(&mut i, &a), Some(Ok(201)));
    let w = WALL_MS;
    assert_eq!(names(&calls)[2..], [alloc::format!("wait [1, 2] {w}"), alloc::format!("wait [1] {}", w - 300)]);
    // Waiting is not CPU: 600 ms passed, all of it inside host calls.
    assert_eq!(i.io_ticks, 600 * 1_000_000);
    // The answers are held for the guest and charged to its memory.
    assert!(i.p2.meter.held() > 0);
}

/// `block` on one pending response waits for exactly that request.
#[test]
fn block_waits_for_one_request() {
    let (mut i, calls) = inv(gateway(vec![1], 50));
    let a = handle(&mut i, "/a");
    let p = sub(&mut i, &a);
    HostPollable::block(&mut i, same(&p)).unwrap();
    assert_eq!(get(&mut i, &a), Some(Ok(201)));
    assert_eq!(names(&calls)[1..], [alloc::format!("wait [1] {WALL_MS}")]);
}

/// A clock pollable and a response: whichever comes first is returned. The wait is bounded by
/// the clock's deadline, so a timer still fires while a request is in flight.
#[test]
fn mixed_clock_and_response_pick_the_earlier() {
    use super::wasi::clocks::monotonic_clock::Host as Mono;
    // The timer (100 ms) comes first: the gateway is asked to wait at most that long.
    let (mut i, calls) = inv(Box::new(|c, _| match c {
        HostCall::FetchStart { .. } => Ok(HostReply::Int(7)),
        HostCall::FetchWait { timeout_ms, .. } => {
            advance_ms(*timeout_ms);
            Ok(HostReply::Unit)
        }
        HostCall::FetchDrop { .. } => Ok(HostReply::Unit),
        other => panic!("unexpected {other:?}"),
    }));
    let a = handle(&mut i, "/slow");
    let pa = sub(&mut i, &a);
    let t = Mono::subscribe_duration(&mut i, 100_000_000).unwrap();
    let got = i.poll(vec![same(&pa), same(&t)]).unwrap();
    assert_eq!(got, [1]);
    assert_eq!(names(&calls)[1..], ["wait [7] 100"]);
    assert_eq!(get(&mut i, &a), None, "the request is still pending");
    // Dropping the unanswered future tells the gateway to forget it.
    HostPollable::drop(&mut i, pa).unwrap();
    ht::HostFutureIncomingResponse::drop(&mut i, a).unwrap();
    assert_eq!(names(&calls).last().unwrap(), "drop 7");

    // The response comes first: the timer is left alone.
    let (mut i, calls) = inv(gateway(vec![1], 20));
    let a = handle(&mut i, "/fast");
    let pa = sub(&mut i, &a);
    let t = Mono::subscribe_duration(&mut i, 100_000_000).unwrap();
    assert_eq!(i.poll(vec![same(&t), same(&pa)]).unwrap(), [1]);
    assert_eq!(names(&calls)[1..], ["wait [1] 100"]);
    assert!(!HostPollable::ready(&mut i, same(&t)).unwrap());
}

/// An unfinished request body still has nothing to wait for: the trap fires, with no host call.
#[test]
fn the_unfinished_body_trap_still_fires() {
    let (mut i, calls) = inv(gateway(vec![], 0));
    let r = request(&mut i, "/post", vec![]);
    let _body = ht::HostOutgoingRequest::body(&mut i, Resource::new_borrow(r.rep())).unwrap().unwrap();
    let f = outgoing_handler::Host::handle(&mut i, r, None).unwrap().unwrap();
    let p = sub(&mut i, &f);
    let e = i.poll(vec![same(&p)]).unwrap_err();
    assert!(e.to_string().contains("outgoing-body.finish"), "{e}");
    let e = HostPollable::block(&mut i, same(&p)).unwrap_err();
    assert!(e.to_string().contains("outgoing-body.finish"), "{e}");
    assert!(calls.lock().unwrap().is_empty());
}

/// A POST: the request starts when its body is finished, not at `handle`.
#[test]
fn a_request_with_a_body_starts_at_finish() {
    use super::wasi::io::streams::HostOutputStream;
    let (mut i, calls) = inv(gateway(vec![1], 10));
    let r = request(&mut i, "/post", vec![]);
    let body = ht::HostOutgoingRequest::body(&mut i, Resource::new_borrow(r.rep())).unwrap().unwrap();
    let f = outgoing_handler::Host::handle(&mut i, r, None).unwrap().unwrap();
    assert!(calls.lock().unwrap().is_empty());
    let s = ht::HostOutgoingBody::write(&mut i, Resource::new_borrow(body.rep())).unwrap().unwrap();
    HostOutputStream::write(&mut i, Resource::new_borrow(s.rep()), b"payload".to_vec()).unwrap().unwrap();
    HostOutputStream::drop(&mut i, s).unwrap();
    ht::HostOutgoingBody::finish(&mut i, body, None).unwrap().unwrap();
    assert_eq!(names(&calls), ["start http://a.example/post"]);
    match &calls.lock().unwrap()[0] {
        HostCall::FetchStart { head, body, .. } => assert_eq!((head.method.as_str(), body.as_slice()), ("GET", &b"payload"[..])),
        _ => unreachable!(),
    }
    let p = sub(&mut i, &f);
    assert_eq!(i.poll(vec![same(&p)]).unwrap(), [0]);
    assert_eq!(get(&mut i, &f), Some(Ok(201)));
}

/// An old gateway answers `internal` to `FetchStart`: that request and every later one run at
/// once with `HttpFetch`, ready right away, as before parallel fetch.
#[test]
fn an_old_gateway_gets_http_fetch() {
    let (mut i, calls) = inv(Box::new(|c, _| match c {
        HostCall::FetchStart { .. } => Err(ErrCode::Internal),
        HostCall::HttpFetch { body, .. } => Ok(HostReply::HttpResp { head: RespHead { status: 200 + body.len() as u16, headers: vec![] }, body: vec![] }),
        other => panic!("unexpected {other:?}"),
    }));
    let r = request(&mut i, "/a", vec![]);
    let f = outgoing_handler::Host::handle(&mut i, r, None).unwrap().unwrap();
    assert_eq!(get(&mut i, &f), Some(Ok(200)), "ready at once");
    let b = handle(&mut i, "/b");
    let p = sub(&mut i, &b);
    assert!(HostPollable::ready(&mut i, same(&p)).unwrap());
    assert_eq!(names(&calls), ["start http://a.example/a", "fetch http://a.example/a", "fetch http://a.example/b"]);
}

/// A refusal of the start (SSRF guard, plan limits) is the request's error, not a reason to try
/// the old way; once the gateway has shown it starts requests, `internal` is an answer too.
#[test]
fn a_refused_start_is_the_requests_error() {
    let mut n = 0;
    let (mut i, calls) = inv(Box::new(move |c, _| match c {
        HostCall::FetchStart { head, .. } if head.url.ends_with("/ok") => {
            n += 1;
            Ok(HostReply::Int(n))
        }
        HostCall::FetchStart { head, .. } if head.url.ends_with("/meta") => Err(ErrCode::Denied),
        HostCall::FetchStart { .. } => Err(ErrCode::Internal),
        HostCall::FetchDrop { .. } => Ok(HostReply::Unit),
        other => panic!("unexpected {other:?}"),
    }));
    let f = handle(&mut i, "/meta");
    assert_eq!(get(&mut i, &f), Some(Err("ErrorCode::HttpRequestDenied".into())));
    let _ok = handle(&mut i, "/ok");
    let g = handle(&mut i, "/broken");
    assert!(get(&mut i, &g).unwrap().unwrap_err().starts_with("ErrorCode::InternalError"));
    assert_eq!(names(&calls), ["start http://a.example/meta", "start http://a.example/ok", "start http://a.example/broken"]);
}

/// A request for a streamed answer runs at once (the stream slot is per call).
#[test]
fn a_streamed_fetch_runs_at_once() {
    let (mut i, calls) = inv(Box::new(|c, _| match c {
        HostCall::HttpFetch { .. } => Ok(HostReply::HttpResp { head: RespHead { status: 200, headers: vec![] }, body: vec![] }),
        other => panic!("unexpected {other:?}"),
    }));
    let r = request(&mut i, "/sse", vec![("x-uno-spark-stream".into(), b"1".to_vec())]);
    let f = outgoing_handler::Host::handle(&mut i, r, None).unwrap().unwrap();
    assert_eq!(get(&mut i, &f), Some(Ok(200)));
    assert_eq!(names(&calls), ["fetch http://a.example/sse"]);
}

/// The wall budget ends the invocation while it waits for a response, as it does in a sleep.
#[test]
fn the_wall_budget_ends_a_wait() {
    let (mut i, calls) = inv(Box::new(|c, wall_left_us| match c {
        HostCall::FetchStart { .. } => Ok(HostReply::Int(1)),
        HostCall::FetchWait { timeout_ms, .. } => {
            assert_eq!(*timeout_ms, wall_left_us / 1000);
            advance_ms(*timeout_ms);
            Ok(HostReply::Unit)
        }
        other => panic!("unexpected {other:?}"),
    }));
    let a = handle(&mut i, "/never");
    let p = sub(&mut i, &a);
    let e = i.poll(vec![same(&p)]).unwrap_err();
    assert!(e.to_string().contains("wall time limit"), "{e}");
    assert_eq!(i.stop, Some(Outcome::WallLimit));
    assert_eq!(names(&calls)[1..], [alloc::format!("wait [1] {WALL_MS}")]);
}

/// A gateway that lost the requests (an error to the wait): every request waited for fails,
/// the guest is not left waiting.
#[test]
fn a_failed_wait_fails_the_requests() {
    let (mut i, _) = inv(Box::new(|c, _| match c {
        HostCall::FetchStart { .. } => Ok(HostReply::Int(1)),
        HostCall::FetchWait { .. } => Err(ErrCode::Unavailable),
        other => panic!("unexpected {other:?}"),
    }));
    let a = handle(&mut i, "/a");
    let p = sub(&mut i, &a);
    assert_eq!(i.poll(vec![same(&p)]).unwrap(), [0]);
    assert_eq!(get(&mut i, &a), Some(Err("ErrorCode::DestinationUnavailable".into())));
}
