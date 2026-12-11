// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Kani proofs of the manager's KV meter at the entry (`cellmsg::kv_gate`, GAPS D1), on the image's
//! own `cellmsg.rs` (included by path in this crate): a cell's KV operations against its account's
//! grant from the gateway. Bounded model checking: every value within the stated bounds, not
//! samples. Run from `cell-system/manager/kani/`:
//!
//! ```text
//! cargo kani --exact --harness kani_proofs::kv_gate_holds_the_grant_first_op
//! cargo kani --exact --harness kani_proofs::kv_gate_holds_the_grant_metered
//! cargo kani --exact --harness kani_proofs::kv_gate_without_a_grant_first_op
//! cargo kani --exact --harness kani_proofs::kv_gate_without_a_grant_metered
//! ```
//!
//! Each property is two harnesses, one for each shape the meters can have before the call: the
//! deploy's first KV operation (no meter of its own yet) and a deploy already metered. Within a
//! harness the maps' keys and size are fixed and every value in them is any value.
//!
//! The maps are the model `BTreeMap` of `alloc-model/` (this crate takes that crate as `alloc` under
//! Kani, `cellmsg.rs` is unchanged): a sorted `Vec` of entries with the same meaning for every
//! method used here (`contains_key`, `len`, `pop_first`, `entry().or_insert_with`, `get_mut`,
//! `insert`, `[]`), held equal to the real map by its test `model_is_btreemap`. With the real
//! B-tree one call of `kv_gate` was about 460 000 steps of the map's node code and did not fit
//! 32 GB. What is proven is `kv_gate`'s own logic over a map that behaves as `BTreeMap` does.
//!
//! Each proof is one call of `kv_gate` from any state a request can be in: any operations already
//! counted in the request (`in_call`), any lease left, any meters. That covers every call of every
//! request, and with it the whole request by induction: `in_call` counts every operation asked for
//! before the check and only grows, and a call is let through only if `in_call` is then within
//! `ops_per_call`, so what one request is let through in all is at most its `ops_per_call`; each
//! call takes from the lease exactly what it was let through, so the lease is spent exactly by
//! that. (A run of several calls in one proof costs the checker about 400 000 steps a call for the
//! map's code alone: two calls no longer fit in 4 GB.)

use crate::cellmsg::{KvGrant, kv_gate};
use alloc::collections::BTreeMap;
use spark_proto::EdgeKvUse;

/// Operations one call may ask for: a `Kv*` host call asks for 1, an `env.KV.batch` request for as
/// many as its body holds (`kv_batch_ops`), so at most its bytes (a request is far below 4 GiB).
const OPS_MAX: u64 = 1 << 32;
/// Operations already counted in the request: far more than any request asks (2^40), so no bound a
/// request can reach is left out; and a meter's counts (2^62: more operations than a node serves
/// in its life).
const IN_CALL_MAX: u64 = 1 << 40;
const METER_MAX: u64 = 1 << 62;

/// The tenant whose cell runs, its deploy; the neighbour account and its deploy.
const TENANT: u64 = 7;
const DEPLOY: u64 = 70;
const OTHER: u64 = 8;
const OTHER_DEPLOY: u64 = 80;

fn any_grant() -> KvGrant {
    KvGrant { bytes: kani::any(), value_max: kani::any(), ops_per_call: kani::any(), reads: kani::any(), writes: kani::any() }
}
fn fields(g: &KvGrant) -> (u64, u64, u64, u64, u64) {
    (g.bytes, g.value_max, g.ops_per_call, g.reads, g.writes)
}
fn any_meter(deploy: u64) -> EdgeKvUse {
    let m = EdgeKvUse { deploy, reads: kani::any(), writes: kani::any(), refused: kani::any() };
    kani::assume(m.reads <= METER_MAX && m.writes <= METER_MAX && m.refused <= METER_MAX);
    m
}
/// The meters before the call: the neighbour deploy's, and the deploy's own if `metered`.
fn any_meters(metered: bool) -> (BTreeMap<u64, EdgeKvUse>, EdgeKvUse, (u64, u64, u64)) {
    let mut used = BTreeMap::new();
    let mine = any_meter(DEPLOY);
    let had = if metered {
        used.insert(DEPLOY, mine.clone());
        (mine.reads, mine.writes, mine.refused)
    } else {
        (0, 0, 0)
    };
    let theirs = any_meter(OTHER_DEPLOY);
    used.insert(OTHER_DEPLOY, theirs.clone());
    (used, theirs, had)
}
/// One call's operations and the request's count before it.
fn any_call() -> (u64, u64, u64) {
    let r: u64 = kani::any();
    let w: u64 = kani::any();
    let in_call: u64 = kani::any();
    kani::assume(r <= OPS_MAX && w <= OPS_MAX && in_call <= IN_CALL_MAX);
    (r, w, in_call)
}

/// A hostile cell's call asking for any number of reads and writes, in a request that has already
/// asked for any number, against any grant of its account (any sizes, any operations a request,
/// any lease left), with the neighbour account's grant and the neighbour deploy's meter in the
/// same maps:
/// - the call is let through only within the grant: the request's count, this call included, is
///   within `ops_per_call`, and the reads and writes within the lease left; the lease then drops
///   by exactly what was let through (never below zero);
/// - a refusal takes nothing from the lease, and refuses for a reason (over the request's
///   operations, or over the lease left);
/// - the request's count grows by every operation asked for, let through or not;
/// - the grant's sizes come back as granted;
/// - the deploy's meter counts every operation: let through as reads and writes, the rest as
///   refused;
/// - the neighbour's grant and its deploy's meter are not touched, nothing else is created;
/// - no arithmetic overflow, no panic.
fn kv_gate_holds_the_grant(metered: bool) {
    let mine = any_grant();
    let g0 = fields(&mine);
    let other = any_grant();
    let o0 = fields(&other);
    let mut grants = BTreeMap::new();
    grants.insert(TENANT, mine);
    grants.insert(OTHER, other);
    let (mut used, theirs, (mr, mw, mf)) = any_meters(metered);
    let (r, w, mut in_call) = any_call();
    let in_before = in_call;
    let res = kv_gate(&mut grants, &mut used, DEPLOY, TENANT, r, w, &mut in_call);
    assert!(in_call == in_before + r + w, "the request's operations counted, let through or not");
    let after = fields(&grants[&TENANT]);
    let u = &used[&DEPLOY];
    assert!(u.deploy == DEPLOY, "the deploy's own meter");
    match res {
        Ok(Some((bytes, value_max))) => {
            assert!(bytes == g0.0 && value_max == g0.1, "the grant's sizes as granted");
            assert!(in_call <= g0.2, "within the request's operations");
            assert!(r <= g0.3 && w <= g0.4, "within the lease left");
            assert!(after == (g0.0, g0.1, g0.2, g0.3 - r, g0.4 - w), "the lease drops by what was let through");
            assert!(u.reads == mr + r && u.writes == mw + w && u.refused == mf, "let through: counted as reads and writes");
        }
        Ok(None) => assert!(false, "a granted account is always metered"),
        Err(()) => {
            assert!(after == g0, "a refusal takes nothing from the lease");
            assert!(in_call > g0.2 || g0.3 < r || g0.4 < w, "refused only over a limit");
            assert!(u.reads == mr && u.writes == mw && u.refused == mf + r + w, "refused: counted as refused");
        }
    }
    assert!(fields(&grants[&OTHER]) == o0 && grants.len() == 2, "the neighbour's grant untouched");
    assert!(used[&OTHER_DEPLOY] == theirs && used.len() == 2, "the neighbour's meter untouched");
}

/// An account the gateway sent no grant for (an older gateway): the call goes on with the node's
/// defaults (`Ok(None)`), nothing is refused, every operation is counted on the deploy's meter,
/// no grant is made up, and the neighbour's grant and meter are not touched.
fn kv_gate_without_a_grant_counts_all(metered: bool) {
    let other = any_grant();
    let o0 = fields(&other);
    let mut grants = BTreeMap::new();
    grants.insert(OTHER, other);
    let (mut used, theirs, (mr, mw, mf)) = any_meters(metered);
    let (r, w, mut in_call) = any_call();
    assert!(kv_gate(&mut grants, &mut used, DEPLOY, TENANT, r, w, &mut in_call) == Ok(None), "no grant: the node's defaults");
    let u = &used[&DEPLOY];
    assert!(u.deploy == DEPLOY && u.reads == mr + r && u.writes == mw + w && u.refused == mf, "the meter counts every operation");
    assert!(fields(&grants[&OTHER]) == o0 && grants.len() == 1 && !grants.contains_key(&TENANT), "no grant made up, the neighbour's untouched");
    assert!(used[&OTHER_DEPLOY] == theirs && used.len() == 2, "the neighbour's meter untouched");
}

#[kani::proof]
#[kani::unwind(4)]
fn kv_gate_holds_the_grant_first_op() {
    kv_gate_holds_the_grant(false)
}
#[kani::proof]
#[kani::unwind(4)]
fn kv_gate_holds_the_grant_metered() {
    kv_gate_holds_the_grant(true)
}
#[kani::proof]
#[kani::unwind(4)]
fn kv_gate_without_a_grant_first_op() {
    kv_gate_without_a_grant_counts_all(false)
}
#[kani::proof]
#[kani::unwind(4)]
fn kv_gate_without_a_grant_metered() {
    kv_gate_without_a_grant_counts_all(true)
}
