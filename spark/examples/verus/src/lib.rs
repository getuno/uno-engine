// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//! Spark on seL4 — a Verus example. Rust whose correctness is proven by Verus
//! before it is built: binary search that never misses, never overflows and never reads out of bounds.
//!
//!   POST /run   body: numbers, then optionally `find K` (e.g. `3 1 4 1 5 9 2 6 find 5`)
//!               → the runner's JSON {ok, stdout, stderr, result, error, truncated, phases_us}
//!   GET  /proof what Verus said about this file   GET /source  this file
//!
//! Everything inside `verus! { … }` is checked by Verus (build.sh). The `requires`/`ensures`/`invariant`
//! lines are the specification; an ordinary build erases them and keeps the code. The HTTP glue at the
//! bottom is ordinary, unverified Rust.

use vstd::prelude::*;

verus! {

/// The specification of "sorted": every element is at most every later one.
pub open spec fn sorted(s: Seq<u64>) -> bool {
    forall|i: int, j: int| 0 <= i <= j < s.len() ==> s[i] <= s[j]
}

/// Checks the order at run time; proven to answer exactly `sorted`.
pub fn is_sorted(v: &Vec<u64>) -> (b: bool)
    ensures b == sorted(v@),
{
    let mut i: usize = 1;
    if v.len() < 2 {
        return true;
    }
    while i < v.len()
        invariant
            1 <= i <= v.len(),
            forall|a: int, b: int| 0 <= a <= b < i ==> v@[a] <= v@[b],
        decreases v.len() - i,
    {
        if v[i - 1] > v[i] {
            assert(!(v@[i - 1] <= v@[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

/// Binary search. Proven: if it answers `Some(i)`, then `v[i] == k`; if `None`, `k` is nowhere in `v`.
/// Also proven by Verus for every input: no index out of bounds, no arithmetic overflow (the midpoint
/// is `lo + (hi - lo) / 2`, not the classic overflowing `(lo + hi) / 2`), and the loop ends.
pub fn search(v: &Vec<u64>, k: u64) -> (r: Option<usize>)
    requires sorted(v@),
    ensures
        match r {
            Some(i) => i < v.len() && v@[i as int] == k,
            None => forall|i: int| 0 <= i < v.len() ==> v@[i] != k,
        },
{
    let mut lo: usize = 0;
    let mut hi: usize = v.len();
    while lo < hi
        invariant
            lo <= hi <= v.len(),
            sorted(v@),
            forall|i: int| 0 <= i < lo ==> v@[i] < k,
            forall|i: int| hi <= i < v.len() ==> v@[i] > k,
        decreases hi - lo,
    {
        let mid = lo + (hi - lo) / 2;
        if v[mid] < k {
            lo = mid + 1;
        } else if v[mid] > k {
            hi = mid;
        } else {
            return Some(mid);
        }
    }
    None
}

/// The only way the glue below searches: the order is checked first, so `search`'s precondition holds.
pub fn find(v: &Vec<u64>, k: u64) -> (r: Option<Option<usize>>)
    ensures
        r.is_none() <==> !sorted(v@),
        r matches Some(Some(i)) ==> i < v.len() && v@[i as int] == k,
        r matches Some(None) ==> forall|i: int| 0 <= i < v.len() ==> v@[i] != k,
{
    if is_sorted(v) { Some(search(v, k)) } else { None }
}

} // verus!

// ---------------------------------------------------------------- HTTP glue (not verified)

use uno_spark::{Request, Response};
use serde_json::json;

const PROOF: &str = include_str!("../proof.txt"); // written by build.sh after Verus ran
const SOURCE: &str = include_str!("lib.rs");

uno_spark::main!(handle);

fn handle(req: Request) -> Response {
    let path = req.path().split('?').next().unwrap_or("/").to_string();
    match (req.method.as_str(), path.as_str()) {
        ("GET", "/proof") => Response::text(200, PROOF),
        ("GET", "/source") => Response::text(200, SOURCE),
        _ => run(&String::from_utf8_lossy(&req.body)),
    }
}

fn run(input: &str) -> Response {
    let t0 = std::time::Instant::now();
    let (nums, key) = match input.split_once("find") {
        Some((a, b)) => (a, b.trim().split(|c: char| !c.is_ascii_digit()).next().and_then(|s| s.parse().ok())),
        None => (input, None),
    };
    let mut v: Vec<u64> = nums.split(|c: char| !c.is_ascii_digit()).filter_map(|s| s.parse().ok()).take(100_000).collect();
    if v.is_empty() {
        v = (0..20u64).map(|n| n * n).collect();
    }
    let k = key.unwrap_or(v[v.len() / 2]);
    let mut out = String::new();
    let shown = |v: &Vec<u64>| if v.len() > 20 { format!("{:?} … ({} numbers)", &v[..20], v.len()) } else { format!("{v:?}") };
    if find(&v, k).is_none() {
        out += &format!("input:  {}\nnot sorted, so the search may not run (its precondition); sorting first\n", shown(&v));
        v.sort_unstable();
    }
    out += &format!("sorted: {}\n", shown(&v));
    match find(&v, k) {
        Some(Some(i)) => out += &format!("find {k}: at index {i} (proven: v[{i}] == {k})\n"),
        Some(None) => out += &format!("find {k}: not there (proven: no element equals {k})\n"),
        None => out += "unreachable: the list was just sorted\n",
    }
    Response::json(200, &json!({"ok": true, "stdout": out, "stderr": "", "result": null, "error": null,
                                "truncated": false, "phases_us": {"exec": t0.elapsed().as_micros() as u64}}))
}
