// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Hardware batch 1 (docs/HW_BATCH_SPARK_1.md): the S1-E cell system measuring itself, without a gateway.
//!
//! The test server has no serial line and no network, so nothing can send `Deploy`/`Invoke` frames. This
//! module (cargo feature `hwbench`, engine.c built with `SPARK_B1=1`) takes the gateway's place: it stages
//! the bench module from a prefilled region, creates cells exactly as `do_invoke` does (same engine calls,
//! same mailbox codec, the product constants of engine.c) and writes the answers to the report pages and the
//! data block (cells/manager/b1.h). What it measures:
//!   - memory on demand: how many simple cells fit the pool (fresh blocks), what a cell holds, the cost of
//!     mapping one 64 KiB cluster from a fresh block and from a reused, audited one, cold and warm requests;
//!   - the CPU limit of every tariff (10 ms, 50 ms, 1 s) on a WASM guest that burns CPU for ever: where the
//!     tick that stops it lands, what is billed, that the cell survives - `REPS` times each;
//!   - the kernel backstop on a cell that ignores its limit (native spin, cell feature `hwbench`).
//! Host calls are not served (the bench guests make none); a guest that tries gets an error.
use super::*;
use alloc::format;
use alloc::string::String;
use spark_proto::InvokeLimits;

unsafe extern "C" {
    fn eng_b1_stage_module() -> i32;
    fn eng_b1_set(name: *const u8, n: u64, v: u64);
    fn eng_b1_page(p: *const u8, n: u64);
    fn eng_b1_row(p: *const u8, n: u64);
    fn eng_b1_verdict(ok: i32, p: *const u8, n: u64);
    fn eng_b1_phase(p: *const u8, n: u64, seconds: u64);
    fn eng_b1_show() -> !;
    fn eng_debug(p: *const u8, n: u64);
    fn eng_cell_over_us(k: i32) -> u64;
    fn eng_const(i: i32) -> u64;
}

fn set(name: &str, v: u64) {
    unsafe { eng_b1_set(name.as_ptr(), name.len() as u64, v) }
}
fn page(s: &str) {
    unsafe { eng_b1_page(s.as_ptr(), s.len() as u64) }
}
fn row(s: &str) {
    unsafe { eng_b1_row(s.as_ptr(), s.len() as u64) }
}
fn verdict(ok: bool, s: &str) {
    unsafe { eng_b1_verdict(ok as i32, s.as_ptr(), s.len() as u64) }
}
fn phase(s: &str, seconds: u64) {
    unsafe { eng_b1_phase(s.as_ptr(), s.len() as u64, seconds) }
}
fn say(s: &str) {
    unsafe { eng_debug(s.as_ptr(), s.len() as u64) }
}
fn stat(i: i32) -> u64 {
    unsafe { eng_stat(i) }
}

/// Free tariff: 128 MB for the guest plus the runtime's reserve, as the gateway deploys it
/// (`spark-gw`: `(mem_mb << 20) + CELL_RUNTIME_RESERVE`).
const CELL_MEM: u64 = (128 << 20) + (192 << 20);
const GUEST_MEM: u64 = 128 << 20;
const WALL_US: u64 = 30_000_000;
const HEAD: &[u8] = br#"{"method":"POST","url":"https://bench.spark.local/test","headers":[["Content-Type","application/json"]]}"#;
const QUICK: &[u8] = br#"{"ops":[{"op":"burn","n":1000}]}"#;
const BURN: &[u8] = br#"{"ops":[{"op":"burn","n":50000000000}]}"#;
const SPIN_HEAD: &[u8] = b"HWBENCH-SPIN";

fn env_reps(v: Option<&str>, default: u64) -> u64 {
    v.and_then(|s| s.parse().ok()).filter(|&n| n > 0).unwrap_or(default)
}

#[derive(Default)]
struct Inv {
    outcome: Option<Outcome>,
    /// The engine stopped the cell (DEATH_*), or creating it failed (100 + code).
    killed: i32,
    cold: bool,
    create_us: u64,
    wall_us: u64,
    guest_us: u64,
    cell_us: u64,
    over_us: u64,
    mem: u64,
    heap: u64,
    init_us: u64,
}

/// One invocation, the way `Manager::do_invoke` + `pump` run it, minus the gateway.
fn invoke(cell: &mut Option<i32>, region: i32, head: &[u8], body: &[u8], cpu_us: u64) -> Inv {
    let mut r = Inv::default();
    let t0 = unsafe { eng_now() };
    let k = match cell.filter(|&k| unsafe { eng_cell_live(k) }) {
        Some(k) => k,
        None => {
            r.cold = true;
            let k = unsafe { eng_cell_create(region, -1, CELL_MEM) };
            r.create_us = us_since(t0);
            if k < 0 {
                *cell = None;
                r.killed = 100 - k;
                return r;
            }
            *cell = Some(k);
            k
        }
    };
    unsafe { eng_cell_begin(k, cpu_us, WALL_US) };
    let limits = InvokeLimits { cpu_us, wall_us: WALL_US, mem_bytes: GUEST_MEM };
    let msg = CellIn::Invoke { limits, seed: [7; 32], realtime_ns: 0, env: Vec::new(), head: head.to_vec(), body: body.to_vec() };
    let mut out = step(k, &msg);
    loop {
        match out {
            Ok(CellOut::HostCall { .. }) => out = step(k, &CellIn::Result { result: Err(spark_proto::ErrCode::Internal) }),
            Ok(CellOut::Log { .. }) => out = step(k, &CellIn::Continue),
            Ok(CellOut::Part { .. } | CellOut::More) => out = Err(StepErr::Protocol),
            Ok(CellOut::Done { outcome, runtime_init_us, heap_bytes, .. }) => {
                r.outcome = Some(outcome);
                r.guest_us = unsafe { eng_cell_guest_cpu_us(k) };
                r.cell_us = unsafe { eng_cell_cpu_us(k) };
                r.over_us = unsafe { eng_cell_over_us(k) };
                r.mem = unsafe { eng_cell_mem(k) };
                r.heap = heap_bytes;
                r.init_us = runtime_init_us;
                if unsafe { eng_cell_fatal(k) } {
                    unsafe { eng_cell_kill(k, DEATH_FAULT) };
                    *cell = None;
                }
                break;
            }
            Err(why) => {
                if matches!(why, StepErr::Protocol) {
                    unsafe { eng_cell_kill(k, DEATH_FAULT) };
                }
                let mut addr = 0u64;
                r.killed = unsafe { eng_cell_death(k, &mut addr) };
                if r.killed == 0 {
                    r.killed = 99;
                }
                r.guest_us = unsafe { eng_cell_guest_cpu_us(k) };
                r.cell_us = unsafe { eng_cell_cpu_us(k) };
                *cell = None;
                break;
            }
        }
    }
    r.wall_us = us_since(t0);
    r
}

#[derive(Default, Clone, Copy)]
struct Dist {
    n: u64,
    min: u64,
    avg: u64,
    p50: u64,
    p99: u64,
    max: u64,
}
fn dist(v: &mut Vec<u64>) -> Dist {
    if v.is_empty() {
        return Dist::default();
    }
    v.sort_unstable();
    let n = v.len();
    Dist { n: n as u64, min: v[0], avg: v.iter().sum::<u64>() / n as u64, p50: v[n / 2], p99: v[n - 1 - (n - 1) / 100], max: v[n - 1] }
}

struct Tier {
    name: &'static str,
    label: &'static str,
    limit_us: u64,
    reps: u64,
}

pub fn run() -> ! {
    let reps = env_reps(option_env!("SPARK_B1_REPS"), 100);
    let reps_1s = env_reps(option_env!("SPARK_B1_REPS_1S"), reps);
    let tiers = [
        Tier { name: "free", label: "Free", limit_us: 10_000, reps },
        Tier { name: "small", label: "Small", limit_us: 50_000, reps },
        Tier { name: "plus", label: "Plus+", limit_us: 1_000_000, reps: reps_1s },
    ];
    let (tick_us, grace_us, max_cells) = unsafe { (eng_const(0), eng_const(1), eng_const(3)) };
    say("S1E-BENCH: product constants: tick 1 ms, backstop = limit + grace; cell memory 128 MiB + 192 MiB reserve\n");
    phase("S1-E: stage the bench module", 30);
    let region = unsafe { eng_b1_stage_module() };
    if region < 0 {
        verdict(false, "S1-E: the bench module could not be staged");
        unsafe { eng_b1_show() }
    }

    // ---- 1. memory on demand: fill the pool with simple cells (every block is fresh)
    phase("S1-E memory: fill the pool with simple cells", 180);
    let pool = stat(0);
    let (f0, c0, m0, r0) = (stat(5), stat(6), stat(19), stat(7));
    let t_fill = unsafe { eng_now() };
    let mut live: Vec<i32> = Vec::new();
    let (mut cell_mem, mut heap_hw, mut init_us, mut first_cold) = (0u64, 0u64, 0u64, 0u64);
    let mut fill_stop = String::from("cell slots");
    while (live.len() as u64) < max_cells {
        let mut c = None;
        let r = invoke(&mut c, region, HEAD, QUICK, tiers[0].limit_us);
        match (c, r.outcome) {
            (Some(k), Some(Outcome::Ok)) => {
                if live.is_empty() {
                    first_cold = r.wall_us;
                    init_us = r.init_us;
                }
                cell_mem = r.mem;
                heap_hw = r.heap;
                live.push(k);
            }
            _ => {
                fill_stop = format!("stop code {} outcome {:?}", r.killed, r.outcome);
                if let Some(k) = c {
                    unsafe { eng_cell_destroy(k) };
                }
                break;
            }
        }
    }
    let fill_us = us_since(t_fill);
    let filled = live.len() as u64;
    let (faults, clusters, map_ns, reused_in_fill) = (stat(5) - f0, stat(6) - c0, stat(19) - m0, stat(7) - r0);
    let cluster_fresh_ns = if clusters > 0 { map_ns / clusters } else { 0 };
    let t_d = unsafe { eng_now() };
    for &k in &live {
        unsafe { eng_cell_destroy(k) };
    }
    let destroy_all_us = us_since(t_d);
    let per_gib = if pool > 0 { filled * (1 << 30) / pool } else { 0 };
    say(&format!(
        "S1E-BENCH fill: {filled} cells in a {} MiB pool ({per_gib} per GiB), {} KiB each, heap high-water {} KiB, {} ms; stopped by: {fill_stop}\n",
        pool >> 20, cell_mem >> 10, heap_hw >> 10, fill_us / 1000
    ));
    say(&format!(
        "S1E-BENCH fill: {faults} page faults, {clusters} clusters mapped, {cluster_fresh_ns} ns per fresh cluster, {reused_in_fill} reused blocks; destroy all {destroy_all_us} us\n"
    ));

    // ---- 2. cold requests on reused blocks (every block audited), then warm requests
    phase("S1-E memory: cold and warm requests", 60);
    let (c1, m1) = (stat(6), stat(19));
    let (mut cold, mut create, mut destroy) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..9 {
        let mut c = None;
        let r = invoke(&mut c, region, HEAD, QUICK, tiers[0].limit_us);
        if let (Some(k), Some(Outcome::Ok)) = (c, r.outcome) {
            cold.push(r.wall_us);
            create.push(r.create_us);
            let t = unsafe { eng_now() };
            unsafe { eng_cell_destroy(k) };
            destroy.push(us_since(t));
        }
    }
    let cluster_reused_ns = if stat(6) > c1 { (stat(19) - m1) / (stat(6) - c1) } else { 0 };
    let (cold_d, create_d, destroy_d) = (dist(&mut cold), dist(&mut create), dist(&mut destroy));
    let mut warm_cell = None;
    let _ = invoke(&mut warm_cell, region, HEAD, QUICK, tiers[0].limit_us);
    let mut warm = Vec::new();
    for _ in 0..100 {
        let t = unsafe { (eng_now(), eng_freq()) };
        let r = invoke(&mut warm_cell, region, HEAD, QUICK, tiers[0].limit_us);
        if r.outcome == Some(Outcome::Ok) {
            // nanoseconds: a warm request on real hardware is tens of microseconds
            warm.push(((unsafe { eng_now() } - t.0) as u128 * 1_000_000_000 / t.1 as u128) as u64);
        }
    }
    let warm_d = dist(&mut warm);
    say(&format!(
        "S1E-BENCH requests: cold median {} us (create {} us), warm median {} ns, destroy {} us; cluster from a reused block {cluster_reused_ns} ns\n",
        cold_d.p50, create_d.p50, warm_d.p50, destroy_d.p50
    ));

    // ---- 3. the CPU limit of every tariff on a WASM guest that never stops
    let mut wasm_ok = true;
    let mut dec_worst = 0u64;
    let mut cpu_rows: Vec<String> = Vec::new();
    for t in &tiers {
        phase(&format!("S1-E CPU limit {}: {} x WASM burn", t.label, t.reps), t.reps * t.limit_us / 500_000 + 60);
        let (mut dec, mut bill, mut cellcpu) = (Vec::new(), Vec::new(), Vec::new());
        let (mut n_lim, mut n_alive) = (0u64, 0u64);
        for _ in 0..t.reps {
            let r = invoke(&mut warm_cell, region, HEAD, BURN, t.limit_us);
            if r.outcome == Some(Outcome::CpuLimit) {
                n_lim += 1;
            }
            if warm_cell.is_some_and(|k| unsafe { eng_cell_live(k) }) {
                n_alive += 1;
            }
            if r.over_us > t.limit_us {
                dec.push(r.over_us - t.limit_us);
            }
            bill.push(r.guest_us.saturating_sub(t.limit_us));
            cellcpu.push(r.cell_us.saturating_sub(t.limit_us));
        }
        let (d, b, c) = (dist(&mut dec), dist(&mut bill), dist(&mut cellcpu));
        let p = format!("e_{}_", t.name);
        for (k, v) in [
            ("limit_us", t.limit_us), ("n", t.reps), ("n_cpulimit", n_lim), ("n_alive", n_alive),
            ("dec_min_us", d.min), ("dec_avg_us", d.avg), ("dec_p99_us", d.p99), ("dec_max_us", d.max),
            ("bill_min_us", b.min), ("bill_avg_us", b.avg), ("bill_p99_us", b.p99), ("bill_max_us", b.max), ("cell_avg_us", c.avg),
        ] {
            set(&format!("{p}{k}"), v);
        }
        wasm_ok &= n_lim == t.reps && n_alive == t.reps && d.n == t.reps;
        dec_worst = dec_worst.max(d.max);
        cpu_rows.push(format!("{:<6}{:>5}ms{:>4}{:>5}{:>5}  stop{:>6}{:>6}{:>6}{:>7}", t.label, t.limit_us / 1000, t.reps, n_lim, n_alive, d.min, d.avg, d.p99, d.max));
        cpu_rows.push(format!("{:<27}  bill{:>6}{:>6}{:>6}{:>7}", "", b.min, b.avg, b.p99, b.max));
        say(&format!(
            "S1E-BENCH cpu {}: limit {} us x {}: cpu_limit {n_lim}, cell alive {n_alive}; stop tick over the limit min {} avg {} p99 {} max {} us; billed over min {} avg {} p99 {} max {} us\n",
            t.label, t.limit_us, t.reps, d.min, d.avg, d.p99, d.max, b.min, b.avg, b.p99, b.max
        ));
    }
    if let Some(k) = warm_cell {
        unsafe { eng_cell_destroy(k) };
    }

    // ---- 4. the backstop on a cell that ignores its limit (native spin): killed at limit + grace
    let mut spin_ok = true;
    let mut spin_worst = 0u64;
    let mut spin_rows: Vec<String> = Vec::new();
    for t in &tiers {
        phase(&format!("S1-E backstop {}: {} x native spin", t.label, t.reps), t.reps * (t.limit_us + grace_us) / 500_000 + 60);
        let mut over = Vec::new();
        let mut n_killed = 0u64;
        for _ in 0..t.reps {
            let mut c = None;
            let r = invoke(&mut c, region, SPIN_HEAD, b"", t.limit_us);
            if r.killed == DEATH_CPU {
                n_killed += 1;
                over.push(r.guest_us.saturating_sub(t.limit_us + grace_us));
            } else if let Some(k) = c {
                unsafe { eng_cell_destroy(k) };
            }
        }
        let d = dist(&mut over);
        let p = format!("s_{}_", t.name);
        for (k, v) in [("n", t.reps), ("n_killed", n_killed), ("kill_min_us", d.min), ("kill_avg_us", d.avg), ("kill_p99_us", d.p99), ("kill_max_us", d.max)] {
            set(&format!("{p}{k}"), v);
        }
        spin_ok &= n_killed == t.reps;
        spin_worst = spin_worst.max(d.max);
        spin_rows.push(format!("{:<6}{:>5}ms{:>5}{:>7}     {:>7}{:>7}{:>7}{:>8}", t.label, t.limit_us / 1000, t.reps, n_killed, d.min, d.avg, d.p99, d.max));
        say(&format!(
            "S1E-BENCH backstop {}: limit {} us + grace {grace_us} us x {}: killed {n_killed}; kill point over limit+grace min {} avg {} p99 {} max {} us\n",
            t.label, t.limit_us, t.reps, d.min, d.avg, d.p99, d.max
        ));
    }

    // ---- 5. the books must balance
    let (pool_free, dirty, audited, ticks, tick_avg) = (stat(1), stat(9), stat(8), stat(10), stat(18));
    say(&format!(
        "S1E-BENCH end: pool {} of {} MiB free, {audited} reused frames audited, {dirty} not zero, {ticks} ticks, average tick {tick_avg} us\n",
        pool_free >> 20, pool >> 20
    ));
    for (k, v) in [
        ("e_grace_us", grace_us), ("e_tick_avg_us", tick_avg), ("e_ticks", ticks), ("e_cell_kb", cell_mem >> 10), ("e_heap_hw_kb", heap_hw >> 10),
        ("e_pool_mb", pool >> 20), ("e_fill_cells", filled), ("e_cells_per_gib", per_gib), ("e_cluster_fresh_ns", cluster_fresh_ns),
        ("e_cluster_reused_ns", cluster_reused_ns), ("e_audit_frames", audited), ("e_audit_dirty", dirty),
        ("e_faults_cold", if filled > 0 { faults / filled } else { 0 }), ("e_cold_req_us", cold_d.p50), ("e_warm_req_us", warm_d.p50 / 1000),
        ("e_create_us", create_d.p50), ("e_destroy_us", destroy_d.p50), ("e_runtime_init_us", init_us), ("e_fill_s", fill_us / 1_000_000),
        ("e_destroy_all_us", destroy_all_us), ("e_pool_free_end_mb", pool_free >> 20),
    ] {
        set(k, v);
    }

    page("S1. S1-E CPU LIMIT BY TARIFF: WASM GUEST (Q2)");
    row("tariff limit   n  lim alive  us over the limit: min avg p99 max");
    for r in &cpu_rows {
        row(r);
    }
    row("lim: ended with cpu_limit; alive: the cell served on.");
    row("stop: guest CPU past the limit at the tick that stops the guest");
    row("bill: billed guest CPU past the limit (stop + unwinding).");
    row(&format!("tick {tick_us} us; average tick measured {tick_avg} us over {ticks} ticks"));

    page("S2. S1-E BACKSTOP: CELL IGNORES ITS LIMIT (Q2)");
    row("tariff limit    n killed  us past limit+grace: min avg p99 max");
    for r in &spin_rows {
        row(r);
    }
    row(&format!("native spin in the cell; grace {} ms (engine.c GRACE_US).", grace_us / 1000));
    row("killed: stopped by the manager on the kernel's CPU count.");

    page("S3. S1-E MEMORY ON DEMAND, SIMPLE CELL (Q4)");
    row(&format!("pool {} MiB filled by {filled} cells = {per_gib} cells per GiB", pool >> 20));
    row(&format!("a cell holds {} KiB (heap high-water {} KiB)", cell_mem >> 10, heap_hw >> 10));
    row(&format!("page faults per cold cell {}", if filled > 0 { faults / filled } else { 0 }));
    row(&format!("first touch, 64 KiB cluster, fresh block   {:>8} ns", cluster_fresh_ns));
    row(&format!("first touch, reused block + zero audit     {:>8} ns", cluster_reused_ns));
    row(&format!("cold request (new cell), median of 9       {:>8} us", cold_d.p50));
    row(&format!("  of it: create the cell                   {:>8} us", create_d.p50));
    row(&format!("  very first cold request                  {:>8} us", first_cold));
    row(&format!("  runtime init in the cell (first)         {:>8} us", init_us));
    row(&format!("warm request, median of 100                {:>8} ns", warm_d.p50));
    row(&format!("destroy a cell, median                     {:>8} us", destroy_d.p50));
    row(&format!("destroy all {filled} cells                    {:>8} us", destroy_all_us));
    row(&format!("reused frames audited {audited}, not zero {dirty}"));
    row(&format!("pool at the end: {} of {} MiB free", pool_free >> 20, pool >> 20));

    verdict(wasm_ok && dec_worst <= tick_us + 500, &format!("Q2 WASM limit: all stopped, cell alive; stop over max {dec_worst} us"));
    verdict(spin_ok, &format!("Q2 backstop: all killed; past limit+grace max {spin_worst} us"));
    verdict(
        filled > 0 && pool_free == pool && dirty == 0 && reused_in_fill == 0,
        &format!("Q4 memory: {per_gib} cells/GiB, {} KiB/cell, pool intact, 0 dirty", cell_mem >> 10),
    );
    say("S1E-BENCH DONE\n");
    unsafe { eng_b1_show() }
}
