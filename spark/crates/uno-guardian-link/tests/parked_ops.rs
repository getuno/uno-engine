// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Requests parked for their ops' cells are bounded (`PARKED_MAX`): each keeps its head, body and
//! the op's input in the guardian PD's heap until the cell answers or `OP_TIMEOUT_MS` passes
//! (results/guardian-json-heap-20261110.md). One more is `503 unavailable`, nothing written; once
//! a cell answers, a new one parks again. Host only, the broker played by hand over rings in memory.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use spark_bmsg::{K_FRAME, K_GUARDIAN_REQ, K_SESSION, MsgHdr, RING_HDR, Reader, Writer};
use spark_proto::Frame;
use uno_guardian_core::policy::{CompileError, Policy, PolicyId, Resource, Ticket, TicketCheck, TicketError};
use uno_guardian_core::{Config, Guardian, MemStore, NoSink};
use uno_guardian_link::{DataLoop, DeferredOps, NoRunner, PARKED_MAX, Service, VouchPolicy};

const CAP: usize = 2 << 20;

struct Fixed;
impl uno_guardian_core::Clock for Fixed {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

/// The tests' vouch key (the PD's is random at every start).
fn vp() -> VouchPolicy {
    VouchPolicy::new([0x5a; 32])
}

/// A vouch ticket of the tests' key, valid long after the tests' clock.
fn vt(account: u64, app: &str, space: &str, operation: &str) -> String {
    vp().ticket(account, app, space, operation, u64::MAX / 2)
}

/// Vouch tickets; every row-level decision allowed.
struct Open;
impl Policy for Open {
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

type Loop = DataLoop<MemStore<NoSink>, Arc<DeferredOps>, NoRunner, Fixed, Open>;

fn head(method: &str, path: &str, auth: &str) -> Vec<u8> {
    json!({"method": method, "path": path, "query": "", "headers": [["authorization", format!("Bearer {auth}")], ["x-uno-now", "1700000000000"], ["content-type", "application/json"]]}).to_string().into_bytes()
}

#[test]
fn parked_ops_are_bounded() {
    let mut to_g = vec![0u64; (RING_HDR + CAP) / 8];
    let mut from_g = vec![0u64; (RING_HDR + CAP) / 8];
    let (to, from) = (to_g.as_mut_ptr() as *mut u8, from_g.as_mut_ptr() as *mut u8);
    let (mut w, mut r) = unsafe { (Writer::new(to, CAP), Reader::new(from, CAP)) };
    unsafe { core::ptr::write_volatile(to.add(spark_bmsg::OFF_AUX) as *mut u64, 1 << 16) };
    let ops = Arc::new(DeferredOps::new());
    let g = Guardian::new(MemStore::new(), ops.clone(), NoRunner, Fixed, Open, Config::default());
    let mut l: Loop = unsafe { DataLoop::new(to, from, CAP, Service::new(g, vp())) };
    l.attach_ops(ops);
    let mut send = |w: &mut Writer, kind: u32, a: u64, id: u64, p: &[u8]| {
        let mut h = MsgHdr::new(kind, p.len());
        (h.a, h.inv) = (a, id);
        assert_eq!(w.put(&h, &[p]), Ok(true));
    };
    let take = |r: &mut Reader| -> Vec<(u64, u16, Value)> {
        let mut out = Vec::new();
        while let Ok(Some(h)) = r.peek() {
            let mut p = vec![0u8; h.len as usize];
            assert!(r.payload(&h, 0, &mut p));
            if h.kind == K_FRAME {
                if let Ok((id, Frame::GuardianResp { head, body }, _)) = spark_proto::decode(&p) {
                    let hd: Value = serde_json::from_slice(&head).unwrap();
                    out.push((id, hd["status"].as_u64().unwrap() as u16, serde_json::from_slice(&body).unwrap_or(Value::Null)));
                }
            }
            r.consume(&h);
        }
        out
    };
    let req = |w: &mut Writer, send: &mut dyn FnMut(&mut Writer, u32, u64, u64, &[u8]), id: u64, h: Vec<u8>, body: Value| {
        let bytes = spark_proto::encode(id, &Frame::GuardianReq { head: h, body: body.to_string().into_bytes() });
        send(w, K_GUARDIAN_REQ, 0, id, &bytes);
    };
    send(&mut w, K_SESSION, 1, 0, &[]);
    l.poll();
    take(&mut r);
    let admin = vt(1, "ops", "bank:main", "admin");
    let op = vt(1, "ops", "bank:main", "op");
    let def = json!({"policy": "", "owner": 1, "tables": {"accounts": {"columns": {"balance": "int"}}},
        "ops": {"credit": {"reads": ["accounts/{to}"], "writes": ["accounts/{to}.balance"], "lang": "js", "code": "export function apply() { return {}; }"}}});
    req(&mut w, &mut send, 1, head("PUT", "/v1/spaces/bank:main", &admin), def);
    l.poll();
    assert_eq!(take(&mut r)[0].1, 200);

    // PARKED_MAX wait; one more is refused at once; nothing else is answered meanwhile
    for i in 0..=PARKED_MAX as u64 {
        req(&mut w, &mut send, 10 + i, head("POST", "/v1/spaces/bank:main/op", &op), json!({"op": "credit", "id": format!("c{i}"), "args": {"to": "a"}}));
        l.poll();
    }
    let got = take(&mut r);
    assert_eq!(l.parked_ops(), PARKED_MAX);
    assert_eq!(got.len(), 1, "{got:?}");
    let (id, st, body) = &got[0];
    assert_eq!((*id, *st), (10 + PARKED_MAX as u64, 503), "{body}");
    assert!(body["message"].as_str().unwrap().contains("retry"), "{body}");
    assert_eq!(l.stats.ops_refused, 1);
    assert_eq!(l.take_op_jobs().len(), PARKED_MAX, "the refused one asked the manager for nothing");

    // a cell answers: its request is answered, and a new one parks in its place
    assert!(l.op_result(1, Err(uno_guardian_core::RunError::Failed("the cell says no".into()))));
    l.poll();
    let got = take(&mut r);
    assert_eq!(got.iter().map(|g| (g.0, g.1)).collect::<Vec<_>>(), vec![(10, 422)], "{got:?}");
    req(&mut w, &mut send, 99, head("POST", "/v1/spaces/bank:main/op", &op), json!({"op": "credit", "id": "c99", "args": {"to": "a"}}));
    l.poll();
    assert!(take(&mut r).is_empty());
    assert_eq!(l.parked_ops(), PARKED_MAX);
    drop((to_g, from_g));
}
