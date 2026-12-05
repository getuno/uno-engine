// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Eviction of idle cells and the return of their memory (docs/EVICTION.md), checked the same
//! way by `selftest` (through `--cell remote`: the native model of the cell system, which runs
//! the same policy code but has no memory to return) and by `sel4check` (seL4 in QEMU, where the
//! memory is real: revoked, zeroed by the kernel, read back by the manager before reuse).
//!
//! In-process there are no warm cells — every request is a fresh instance in the gateway — so
//! only the tariff's parameters are checked there.
use super::{Report, call, spark};
use serde_json::json;
use spark_core::vfs::Bundle;
use spark_gw::exec::Spark;
use spark_gw::plan::{self, Plan};
use spark_gw::{Gateway, HttpOut};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Idle time of the Sparks that are meant to be evicted for being idle: long enough for a warm
/// request to follow a cold one under emulation, short enough to wait for.
const IDLE_SHORT_MS: u32 = 3_000;
/// Stand-ins for the Free and the paid idle time in the pressure check: the order under pressure
/// depends only on which is shorter, and neither may run out while an emulator fills the pool.
const IDLE_LO_MS: u32 = 3_600_000;
const IDLE_HI_MS: u32 = 7_200_000;
/// Cells evicted for being idle and then replaced by another account's: how many, MB dirtied by each.
const N: usize = 3;
const MB: u64 = 16;
/// The pressure check: MB dirtied by the paid cell, the two Free-class cells and each "Always on"
/// cell that fills the pool. Every evictable cell is larger than what one more "Always on" cell
/// needs, so each step evicts at most one of them and the order shows in the pool's free bytes.
const PAID_MB: u64 = 16;
const FREE_MB: [u64; 2] = [24, 32];
const PIN_MB: u64 = 12;
const PIN_MAX: usize = 64;

/// "Always on": never evicted. Also what a check uses to hold memory on purpose.
pub fn pinned(mut s: Spark) -> Spark {
    s.always_on = true;
    s
}

/// CPU limit of the Sparks that dirty memory here or run under emulation (as the suites' own
/// functional Sparks): filling megabytes is not what Free's 10 ms are for, and none of these
/// checks is about CPU. `ev-cold` keeps the tariff's exact limit.
const CPU_MS: u64 = 60_000;

fn tune(mut s: Spark) -> Spark {
    s.dev_cpu_ms = Some(CPU_MS);
    s
}

fn idle(mut s: Spark, ms: u32) -> Spark {
    s.dev_idle_ms = Some(ms);
    s
}

fn stats(gw: &Gateway) -> HashMap<String, u64> {
    gw.cell_stats().into_iter().collect()
}

fn mem(o: &HttpOut) -> u64 {
    o.trace.map_or(0, |t| t.cell_mem_bytes)
}

fn cell(o: &HttpOut) -> Option<(u32, bool)> {
    o.trace.map(|t| (t.cell, t.cold))
}

fn ping(gw: &Gateway, name: &str) -> HttpOut {
    call(gw, name, json!([{"op": "kv_get", "key": "a"}]))
}

fn dirty(gw: &Gateway, name: &str, mb: u64) -> HttpOut {
    call(gw, name, json!([{"op": "dirty", "mb": mb}]))
}

/// All of `conds` hold; if not, which do not (put in front of the row's detail).
fn all(conds: &[(&str, bool)]) -> (bool, String) {
    let no: Vec<&str> = conds.iter().filter(|(_, ok)| !ok).map(|(n, _)| *n).collect();
    (no.is_empty(), if no.is_empty() { String::new() } else { format!("NOT: {}; ", no.join(", ")) })
}

fn deploy(gw: &mut Gateway, code: &[u8], s: Spark) {
    let name = s.name.clone();
    gw.deploy(s, code, Bundle::empty()).unwrap_or_else(|e| panic!("deploy {name}: {e}"));
}

/// `code`: the hostfns module.
pub fn run(gw: &mut Gateway, rep: &mut Report, code: &[u8]) {
    let (free_ms, paid_ms, on_ms) = (plan::idle_ms(Plan::Free, false), plan::idle_ms(Plan::Small, false), plan::idle_ms(Plan::Free, true));
    deploy(gw, code, idle(spark("ev-cold", 304, Plan::Free), IDLE_SHORT_MS));
    let c1 = ping(gw, "ev-cold");
    // Is there a cell system to ask? In-process the gateway has nothing to evict.
    let remote = gw.evict("ev-cold");
    let c1b = ping(gw, "ev-cold");
    rep.check(
        "eviction parameters: a Spark's idle time by tariff — Free within the design's 30–60 s, paid longer, Always on never (docs/EVICTION.md); asking for an eviction never costs a request",
        (30_000..=60_000).contains(&free_ms) && paid_ms > free_ms && on_ms == spark_proto::evict::IDLE_NEVER && c1.status == 200 && c1b.status == 200 && (!remote || cell(&c1b).is_some_and(|(_, cold)| cold)),
        format!(
            "Free {} s, paid {} s, Always on never; {}: before {} / after asking {} (cold {:?})",
            free_ms / 1000,
            paid_ms / 1000,
            if remote { "cell system" } else { "in-process, no warm cells" },
            c1.status,
            c1b.status,
            cell(&c1b).map(|(_, c)| c)
        ),
    );
    if !remote {
        gw.undeploy("ev-cold");
        return;
    }
    let d = |a: &HashMap<String, u64>, b: &HashMap<String, u64>, k: &str| b.get(k).copied().unwrap_or(0).saturating_sub(a.get(k).copied().unwrap_or(0));
    let g = |a: &HashMap<String, u64>, k: &str| a.get(k).copied().unwrap_or(0);

    // Start from a machine without cells: the warm cells of everything deployed so far go — by
    // the gateway's request, which is what that request is for.
    for n in gw.spark_names() {
        gw.evict(&n);
    }
    let s0 = stats(gw);
    let empty = g(&s0, "cells_live") == 0 && g(&s0, "pool_free_bytes") == g(&s0, "pool_bytes") && g(&s0, "pool_bytes") > 0;

    // --- idle: N cells of account 301 dirty their memory and are left alone, next to an "Always
    // on" cell and a Free one at the tariff's exact limits. Nothing is sent while they sit.
    let t0 = Instant::now();
    deploy(gw, code, pinned(tune(spark("ev-on", 303, Plan::Small))));
    let on1 = ping(gw, "ev-on");
    let c2 = ping(gw, "ev-cold");
    let mut a_ok = on1.status == 200 && c2.status == 200;
    let mut a_mem = 0;
    for i in 0..N {
        let name = format!("ev-a{i}");
        deploy(gw, code, idle(tune(spark(&name, 301, Plan::Free)), IDLE_SHORT_MS));
        let o = dirty(gw, &name, MB);
        a_ok &= o.status == 200 && mem(&o) >= MB << 20;
        a_mem += mem(&o);
    }
    let quiet = Duration::from_millis(IDLE_SHORT_MS as u64 + 1500);
    std::thread::sleep(quiet);
    // The first frame after the silence. On a slow host the idle time may not be over for the
    // system yet: ask again for a while (that the system woke up by itself is `evict_timer_wakes`).
    let mut s1 = stats(gw);
    let mut asked = 1;
    while d(&s0, &s1, "evicted_idle") < N as u64 + 1 && asked < 40 {
        std::thread::sleep(Duration::from_millis(500));
        s1 = stats(gw);
        asked += 1;
    }
    let (ok, no) = all(&[
        ("the machine was empty before", empty),
        ("every request served", a_ok),
        ("all of them evicted for being idle", d(&s0, &s1, "evicted_idle") == N as u64 + 1),
        ("the system woke by itself", d(&s0, &s1, "evict_timer_wakes") >= 1),
        ("the gateway asked for nothing", d(&s0, &s1, "evicted_gateway") == 0),
        ("only the Always on cell is left", g(&s1, "cells_live") == 1),
        ("all their memory is back", g(&s1, "pool_free_bytes") + mem(&on1) == g(&s0, "pool_free_bytes")),
    ]);
    rep.check(
        "idle eviction: cells without a request for their idle time are evicted by the cell system on its own clock — the gateway sends nothing — and all their memory is back in the pool",
        ok,
        format!(
            "{no}before: {} cells, pool free {} KB; {N} cells of one account held {} KB, idle time {} s; {} ms of silence, then Stats ×{asked}: evicted_idle +{}, the system woke by its own clock {} time(s), cells live {}, pool free {} KB of {} KB (the Always on cell holds {} KB); {} s",
            g(&s0, "cells_live"),
            g(&s0, "pool_free_bytes") >> 10,
            a_mem >> 10,
            IDLE_SHORT_MS / 1000,
            quiet.as_millis(),
            d(&s0, &s1, "evicted_idle"),
            d(&s0, &s1, "evict_timer_wakes"),
            g(&s1, "cells_live"),
            g(&s1, "pool_free_bytes") >> 10,
            g(&s1, "pool_bytes") >> 10,
            mem(&on1) >> 10,
            t0.elapsed().as_secs()
        ),
    );

    // --- "Always on" sat through the same silence
    let on2 = ping(gw, "ev-on");
    rep.check(
        "Always on: its warm cell is not evicted while idle neighbours are — the next request is served by the same cell, not a cold start",
        on2.status == 200 && cell(&on1).is_some_and(|(k, cold)| cold && cell(&on2) == Some((k, false))),
        format!("first {} {:?}, after the silence {} {:?} (cell, cold)", on1.status, cell(&on1), on2.status, cell(&on2)),
    );

    // --- the next request of an evicted Spark: a cold start, not an error, and at the tariff's
    // exact CPU limit — the start-up has its own allowance, as on the first request
    let limit_us = plan::limits(Plan::Free).cpu_ms_per_call * 1000;
    let c3 = ping(gw, "ev-cold");
    let c4 = ping(gw, "ev-cold");
    let u3 = c3.usage.unwrap_or_default();
    rep.check(
        "after eviction the next request is a cold start, not an error: 200 at Free's exact CPU limit (start-up is outside it, under START_ALLOWANCE_US), and the request after it is warm",
        c3.status == 200
            && cell(&c3).is_some_and(|(_, cold)| cold)
            && u3.cpu_us <= limit_us
            && u3.start_cpu_us() < spark_proto::START_ALLOWANCE_US
            && c4.status == 200
            && cell(&c4) == cell(&c3).map(|(k, _)| (k, false)),
        format!(
            "{} cold {:?}: start-up {} µs of CPU (allowance {} µs), guest {} µs of the tariff's {} µs; then {} {:?} (cell, cold)",
            c3.status,
            cell(&c3).map(|(_, c)| c),
            u3.start_cpu_us(),
            spark_proto::START_ALLOWANCE_US,
            u3.cpu_us,
            limit_us,
            c4.status,
            cell(&c4)
        ),
    );

    // --- seL4 only: the evicted memory under another account. The pool hands out the blocks
    // freed last first, so the N new cells get the evicted cells' blocks (all 0xa5 when they were
    // revoked); the manager reads back every frame of a reused block before a cell sees it.
    if s1.contains_key("audit_frames") {
        let mut b_ok = true;
        for i in 0..N {
            let name = format!("ev-b{i}");
            deploy(gw, code, tune(spark(&name, 302, Plan::Free)));
            let o = dirty(gw, &name, MB);
            b_ok &= o.status == 200 && cell(&o).is_some_and(|(_, cold)| cold);
        }
        let s2 = stats(gw);
        let (blocks, frames) = (N as u64 * MB * 16, N as u64 * MB * 256);
        rep.check(
            "evicted memory is zeroed before another account gets it: new cells of another account reuse the evicted cells' blocks and every reused frame reads back zero",
            b_ok && d(&s1, &s2, "blocks_reused") >= blocks && d(&s1, &s2, "audit_frames") >= frames && d(&s1, &s2, "audit_dirty_frames") == 0 && g(&s2, "audit_dirty_frames") == 0,
            format!(
                "{N} evicted cells of account 301 had dirtied {} MB each; {N} new cells of account 302: reused blocks {} (≥ {blocks}), frames read back {} (≥ {frames}), not zero: {}",
                MB,
                d(&s1, &s2, "blocks_reused"),
                d(&s1, &s2, "audit_frames"),
                g(&s2, "audit_dirty_frames")
            ),
        );
        for i in 0..N {
            gw.undeploy(&format!("ev-b{i}"));
        }
    }
    for i in 0..N {
        gw.undeploy(&format!("ev-a{i}"));
    }
    gw.undeploy("ev-on");
    gw.undeploy("ev-cold");

    // --- a gateway that asks all the time: the customer pays with cold starts, never with a refusal
    let s2 = stats(gw);
    deploy(gw, code, tune(spark("ev-ask", 305, Plan::Small)));
    let first = ping(gw, "ev-ask");
    let mut served = (first.status == 200) as u32;
    let mut colds = cell(&first).is_some_and(|(_, c)| c) as u32;
    for _ in 0..5 {
        gw.evict("ev-ask");
        let o = ping(gw, "ev-ask");
        served += (o.status == 200) as u32;
        colds += cell(&o).is_some_and(|(_, c)| c) as u32;
    }
    for _ in 0..200 {
        gw.evict("ev-ask");
    }
    let o = ping(gw, "ev-ask");
    served += (o.status == 200) as u32;
    colds += cell(&o).is_some_and(|(_, c)| c) as u32;
    let warm = ping(gw, "ev-ask");
    let s3 = stats(gw);
    rep.check(
        "a gateway that asks for eviction before every request (and 200 times in a row): every request is served, by a cold start — none is refused; left alone, the Spark is warm again",
        served == 7 && colds == 7 && d(&s2, &s3, "evicted_gateway") == 6 && d(&s2, &s3, "cells_created") == 7 && warm.status == 200 && cell(&warm).is_some_and(|(_, c)| !c),
        format!("7 requests: {served} served, {colds} cold; evicted_gateway +{}, cells created +{}; then left alone: {} {:?} (cell, cold)", d(&s2, &s3, "evicted_gateway"), d(&s2, &s3, "cells_created"), warm.status, cell(&warm)),
    );
    gw.undeploy("ev-ask");

    // --- pressure: a paid cell (the oldest), two Free-class cells, then "Always on" cells until
    // the machine says no. Whose memory each step took shows in the pool's free bytes.
    let t0 = Instant::now();
    let s3 = stats(gw);
    deploy(gw, code, idle(tune(spark("ev-paid", 306, Plan::Small)), IDLE_HI_MS));
    deploy(gw, code, idle(tune(spark("ev-free-0", 307, Plan::Free)), IDLE_LO_MS));
    deploy(gw, code, idle(tune(spark("ev-free-1", 308, Plan::Free)), IDLE_LO_MS));
    let p = dirty(gw, "ev-paid", PAID_MB);
    let f0 = dirty(gw, "ev-free-0", FREE_MB[0]);
    let f1 = dirty(gw, "ev-free-1", FREE_MB[1]);
    let seeded = p.status == 200 && f0.status == 200 && f1.status == 200;
    // Cumulative bytes taken from evicted cells, as they must come: the older Free cell, the
    // other Free cell, and only then the paid one although it is the oldest of all.
    let want = [mem(&f0), mem(&f0) + mem(&f1), mem(&f0) + mem(&f1) + mem(&p)];
    let (mut chain, mut taken, mut pins, mut refusal) = (Vec::new(), 0u64, 0usize, None);
    let mut before = g(&stats(gw), "pool_free_bytes");
    for i in 0..PIN_MAX {
        let name = format!("ev-pin-{i}");
        deploy(gw, code, pinned(tune(spark(&name, 309, Plan::Small))));
        let o = dirty(gw, &name, PIN_MB);
        let after = g(&stats(gw), "pool_free_bytes");
        // What this step's cell holds came from the free bytes and from evicted cells.
        let from_evicted = (after + if o.status == 200 { mem(&o) } else { 0 }).saturating_sub(before);
        if from_evicted > 0 {
            taken += from_evicted;
            chain.push(taken);
        }
        before = after;
        if o.status != 200 {
            refusal = Some(o);
            break;
        }
        pins = i + 1;
    }
    let s4 = stats(gw);
    let refused = refusal.as_ref().is_some_and(|o| o.status == 503 && o.error_code == Some("unavailable") && o.trap.as_deref().is_some_and(|t| t.contains("out of memory")));
    for i in 0..=pins {
        gw.undeploy(&format!("ev-pin-{i}"));
    }
    // With the pressure gone the evicted Sparks are simply served again.
    let back: Vec<HttpOut> = ["ev-free-0", "ev-free-1", "ev-paid"].iter().map(|n| ping(gw, n)).collect();
    let (ok, no) = all(&[
        ("the three evictable cells were made", seeded),
        ("memory was taken in the order Free (older), Free, paid", chain == want),
        ("the refusal is 503 unavailable, out of memory", refused),
        ("Always on cells were served", pins >= 1),
        ("three evictions under pressure", d(&s3, &s4, "evicted_pressure") == 3),
        ("none for being idle", d(&s3, &s4, "evicted_idle") == 0),
        ("only Always on cells are left", g(&s4, "cells_live") == pins as u64),
        ("the evicted Sparks are served again, cold", back.iter().all(|o| o.status == 200 && cell(o).is_some_and(|(_, c)| c))),
    ]);
    rep.check(
        "memory pressure: with the pool full, idle cells are evicted for the request that needs memory — Free first, oldest first, then paid; Always on never: the machine refuses (503) only when Always on cells hold it all; the evicted Sparks come back with a cold start",
        ok,
        format!(
            "{no}cells live {}; paid cell {} KB (oldest), Free cells {} and {} KB; {pins} Always on cells of {} MB served, then {}; bytes taken from evicted cells, cumulative: {:?} KB (want {:?}); evicted_pressure +{}, evicted_idle +{}; back: {:?}; {} s",
            g(&s4, "cells_live"),
            mem(&p) >> 10,
            mem(&f0) >> 10,
            mem(&f1) >> 10,
            PIN_MB,
            refusal.as_ref().map_or("no refusal".to_string(), |o| format!("{} {:?} \"{}\"", o.status, o.error_code, o.trap.as_deref().unwrap_or(""))),
            chain.iter().map(|b| b >> 10).collect::<Vec<_>>(),
            want.map(|b| b >> 10),
            d(&s3, &s4, "evicted_pressure"),
            d(&s3, &s4, "evicted_idle"),
            back.iter().map(|o| (o.status, cell(o).map(|(_, c)| c))).collect::<Vec<_>>(),
            t0.elapsed().as_secs()
        ),
    );
    for n in ["ev-free-0", "ev-free-1", "ev-paid"] {
        gw.undeploy(n);
    }

    // --- the counters, and nothing lost on the way
    let end = stats(gw);
    rep.check(
        "eviction counters are in StatsReply, and every cell is accounted for: created = destroyed + live, the pool is whole after the checks",
        ["cells_warm", "evicted_idle", "evicted_pressure", "evicted_gateway", "evict_timer_wakes"].iter().all(|k| end.contains_key(*k))
            && g(&end, "cells_created") == g(&end, "cells_destroyed") + g(&end, "cells_live")
            && g(&end, "cells_live") == 0
            && g(&end, "cells_warm") == 0
            && g(&end, "pool_free_bytes") == g(&end, "pool_bytes"),
        format!(
            "evicted_idle {}, evicted_pressure {}, evicted_gateway {}, evict_timer_wakes {}, cells_warm {}; cells created {} = destroyed {} + live {}; pool free {} of {} KB",
            g(&end, "evicted_idle"),
            g(&end, "evicted_pressure"),
            g(&end, "evicted_gateway"),
            g(&end, "evict_timer_wakes"),
            g(&end, "cells_warm"),
            g(&end, "cells_created"),
            g(&end, "cells_destroyed"),
            g(&end, "cells_live"),
            g(&end, "pool_free_bytes") >> 10,
            g(&end, "pool_bytes") >> 10
        ),
    );
}
