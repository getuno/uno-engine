// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark limits per tariff (docs/S1_DESIGN.md §8.1).
//! `[decided]` values are product decisions; `[proposed]` are proposals awaiting a decision.
//! In production the console keeps the same table next to its plan definitions.

use serde::{Deserialize, Serialize};
use std::str::FromStr;

/// THE ONE SWITCH: is the CPU of a call's start-up (cold start: runtime start in a cold cell,
/// instance creation — `spark_proto::Usage::start_cpu_us`) charged to the customer's CPU on top
/// of the guest's? `false` (product decision: the cold start is not part of the
/// per-call CPU limit; whether it is charged from the CPU pool is still open, the recommendation
/// is not to): `cpu_us`/`cpu_ms` in the local meter and in the console's usage batches are guest
/// code only. `true`: the start-up is added to both. Either way it is never under the tariff's
/// per-call CPU limit, and the meter counts it apart (`AccountUsage::start_cpu_us`).
pub const CHARGE_START_CPU: bool = false;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Plan {
    Free,
    Small,
    Plus,
    Pro,
    Max,
}

impl Plan {
    pub fn as_str(self) -> &'static str {
        match self {
            Plan::Free => "free",
            Plan::Small => "small",
            Plan::Plus => "plus",
            Plan::Pro => "pro",
            Plan::Max => "max",
        }
    }
}

impl FromStr for Plan {
    type Err = String;
    fn from_str(s: &str) -> Result<Plan, String> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "free" => Plan::Free,
            "small" => Plan::Small,
            "plus" => Plan::Plus,
            "pro" => Plan::Pro,
            "max" => Plan::Max,
            _ => return Err(format!("unknown plan {s}")),
        })
    }
}

/// Also the wire shape of `limits` in a console quota lease (docs/S2_CONSOLE_LINK.md §8): the JSON
/// keys are these field names, every one is required (a missing limit must never turn into "no
/// limit"), unknown keys are ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkLimits {
    pub calls_per_month: u64,      // [decided]
    pub concurrency: u32,          // [decided]
    pub cpu_ms_per_call: u64,      // [decided]
    pub wall_s_per_call: u64,      // [decided]
    pub mem_mb: u64,               // [proposed]
    pub subrequests_per_call: u32, // fetch + ai + db + storage [proposed]
    pub kv_ops_per_call: u32,      // [proposed]
    pub kv_bytes: u64,             // [proposed]
    pub kv_value_max: usize,       // [proposed]
    pub kv_reads_per_month: u64,   // [proposed]
    pub kv_writes_per_month: u64,  // [proposed]
    pub db: bool,                  // Free has no databases
    pub body_max: usize,           // request/response/fetch body [proposed]
    /// Requests a second per account, all its Sparks together. The front
    /// (spark-serve) keeps a token bucket of `2 × rps` per account: a burst of twice the rate,
    /// refilled at `rps` a second; the customer is shown `rps`. Console: `Limits.RequestsPerSecond`.
    pub rps: u32,
    /// Sparks (apps) an account may hold; hidden `/v1/run` code is not one.
    /// Console: `Limits.Sparks`.
    pub sparks: u32,
}

impl SparkLimits {
    /// Sanity bounds for limits that arrive from outside the process (a console lease). They are
    /// several times above the largest tariff: a garbled answer must not make the gateway reserve
    /// absurd memory or wait forever, and must not zero a customer's limits either.
    pub fn validate(&self) -> Result<(), String> {
        fn range<T: PartialOrd + std::fmt::Display + Copy>(name: &str, v: T, lo: T, hi: T) -> Result<(), String> {
            if v < lo || v > hi { Err(format!("limits.{name} = {v} is outside {lo}..={hi}")) } else { Ok(()) }
        }
        range("calls_per_month", self.calls_per_month, 1, 1_000_000_000_000)?;
        range("concurrency", self.concurrency, 1, 100_000)?;
        range("cpu_ms_per_call", self.cpu_ms_per_call, 1, 600_000)?;
        range("wall_s_per_call", self.wall_s_per_call, 1, 3600)?;
        range("mem_mb", self.mem_mb, 1, 4096)?;
        range("subrequests_per_call", self.subrequests_per_call, 0, 100_000)?;
        range("kv_ops_per_call", self.kv_ops_per_call, 0, 1_000_000)?;
        range("kv_bytes", self.kv_bytes, 0, 1 << 44)?;
        range("kv_value_max", self.kv_value_max, 0, 64 << 20)?;
        range("kv_reads_per_month", self.kv_reads_per_month, 0, 10_000_000_000_000)?;
        range("kv_writes_per_month", self.kv_writes_per_month, 0, 10_000_000_000_000)?;
        // The runtime's own cap on a body is 16 MiB.
        range("body_max", self.body_max, 1, 16 << 20)?;
        range("rps", self.rps, 1, 100_000)?;
        range("sparks", self.sparks, 1, 100_000)?;
        Ok(())
    }
}

/// Eviction of idle cells (docs/EVICTION.md; docs/CELLS_DESIGN.md §4: "Free after 30–60 s idle,
/// paid plans later, Always on never"). How long a Spark's warm cell may sit without a
/// request before the cell system destroys it and takes its memory back; the next request is then
/// a cold start. The cell system also orders by it when the machine runs out of memory: the
/// shorter the idle time, the earlier the cell goes (Free before paid), least recently used first.
pub const IDLE_FREE_MS: u32 = 60_000; // [proposed] the upper end of the design's 30–60 s
/// [proposed] The design says only "longer" for paid tariffs; one figure for all of them, so
/// that under memory pressure paid cells go strictly by age.
pub const IDLE_PAID_MS: u32 = 600_000;

/// The idle time sent with a deploy (`Frame::DeploySigned::idle_ms`).
pub fn idle_ms(plan: Plan, always_on: bool) -> u32 {
    match (always_on, plan) {
        (true, _) => spark_proto::evict::IDLE_NEVER,
        (false, Plan::Free) => IDLE_FREE_MS,
        (false, _) => IDLE_PAID_MS,
    }
}

/// Parallel `fetch` of components (docs/PARALLEL_FETCH_PLAN.md, option C): requests one call may
/// have started and not yet collected — Free, then paid plans. Over it the next start is refused
/// with `limit` (and a line in the app's log). With the plan's body limit this bounds what a call
/// can make the gateway hold for it: 4 × 10 MB on Free. [proposed] Overridable per front
/// (`FetchPolicy::parallel_free` / `parallel_paid`; spark-serve `SPARK_FETCH_PARALLEL_FREE` /
/// `SPARK_FETCH_PARALLEL_PAID`).
pub const FETCH_PARALLEL_FREE: usize = 4;
pub const FETCH_PARALLEL_PAID: usize = 8;
/// Started requests (one thread each) in flight in the whole process, every call together; over
/// it a start is refused with `limit`. Like `SPARK_STREAMS_MAX` for streams. [proposed]
/// Overridable (`FetchPolicy::threads_max`; spark-serve `SPARK_FETCH_THREADS_MAX`).
pub const FETCH_THREADS_MAX: usize = 512;

const MB: u64 = 1 << 20;
const GB: u64 = 1 << 30;

pub fn limits(plan: Plan) -> SparkLimits {
    let base = SparkLimits {
        calls_per_month: 1_000_000,
        concurrency: 10,
        cpu_ms_per_call: 10,
        wall_s_per_call: 30,
        mem_mb: 128,
        subrequests_per_call: 50,
        kv_ops_per_call: 1000,
        kv_bytes: 100 * MB,
        kv_value_max: 64 << 10,
        kv_reads_per_month: 3_000_000,
        kv_writes_per_month: 300_000,
        db: false,
        body_max: 10 << 20,
        rps: 5,
        sparks: 3,
    };
    let paid = |calls, rps, sparks, conc, cpu, mem, kv_bytes, kv_mult: u64| SparkLimits {
        calls_per_month: calls,
        rps,
        sparks,
        concurrency: conc,
        cpu_ms_per_call: cpu,
        wall_s_per_call: 300,
        mem_mb: mem,
        subrequests_per_call: 1000,
        kv_ops_per_call: 10_000,
        kv_bytes,
        kv_value_max: 1 << 20,
        kv_reads_per_month: 30_000_000 * kv_mult,
        kv_writes_per_month: 3_000_000 * kv_mult,
        db: true,
        body_max: 10 << 20,
    };
    // The tariff scale: Sparks · requests a month · requests a second. Free 3 · 1M · 5/s,
    // Small 5 · 2M · 10/s, Plus 20 · 5M · 25/s, Pro 50 · 20M · 100/s, Max 200 · 100M · 300/s.
    match plan {
        Plan::Free => base,
        Plan::Small => paid(2_000_000, 10, 5, 50, 50, 128, GB, 1),
        Plan::Plus => paid(5_000_000, 25, 20, 200, 1000, 256, 5 * GB, 3),
        Plan::Pro => paid(20_000_000, 100, 50, 1000, 1000, 512, 20 * GB, 10),
        Plan::Max => paid(100_000_000, 300, 200, 3000, 1000, 512, 50 * GB, 30),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rows of the tariff table that carry numbers for the customer: Sparks, requests a month,
    /// requests a second, plus concurrency and CPU per call. The console keeps the same table
    /// (`SparkLimitsFor` and its test there); change both together.
    #[test]
    fn tariff_table_matches_the_console_document() {
        let want = [
            (Plan::Free, 3, 1_000_000, 5, 10, 10),
            (Plan::Small, 5, 2_000_000, 10, 50, 50),
            (Plan::Plus, 20, 5_000_000, 25, 200, 1000),
            (Plan::Pro, 50, 20_000_000, 100, 1000, 1000),
            (Plan::Max, 200, 100_000_000, 300, 3000, 1000),
        ];
        for (plan, sparks, calls, rps, conc, cpu_ms) in want {
            let l = limits(plan);
            assert_eq!((l.sparks, l.calls_per_month, l.rps, l.concurrency, l.cpu_ms_per_call), (sparks, calls, rps, conc, cpu_ms), "{plan:?}");
            l.validate().unwrap_or_else(|e| panic!("{plan:?}: {e}"));
            assert_eq!(plan.as_str().parse::<Plan>(), Ok(plan));
        }
    }

    /// `limits` of a lease: exactly the field names of `SparkLimits`, all required.
    #[test]
    fn lease_limits_json_uses_the_field_names_and_requires_every_one() {
        let full = serde_json::json!({
            "calls_per_month": 2000000u64, "rps": 10, "sparks": 5, "concurrency": 50, "cpu_ms_per_call": 50, "wall_s_per_call": 300,
            "mem_mb": 128, "subrequests_per_call": 1000, "kv_ops_per_call": 10000, "kv_bytes": 1073741824u64,
            "kv_value_max": 1048576, "kv_reads_per_month": 30000000u64, "kv_writes_per_month": 3000000u64,
            "db": true, "body_max": 10485760
        });
        let l: SparkLimits = serde_json::from_value(full.clone()).unwrap();
        assert_eq!(l, limits(Plan::Small));
        assert_eq!(serde_json::to_value(l).unwrap(), full, "serialized keys are the same 15 names");
        for key in full.as_object().unwrap().keys() {
            let mut v = full.clone();
            v.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<SparkLimits>(v).is_err(), "limits without {key} must be refused");
        }
        let mut extra = full.clone();
        extra["bundle_mb"] = serde_json::json!(25);
        assert_eq!(serde_json::from_value::<SparkLimits>(extra).unwrap(), l, "unknown keys are ignored");
        let mut neg = full.clone();
        neg["concurrency"] = serde_json::json!(-1);
        assert!(serde_json::from_value::<SparkLimits>(neg).is_err());
        let mut text = full.clone();
        text["db"] = serde_json::json!("yes");
        assert!(serde_json::from_value::<SparkLimits>(text).is_err());
    }

    /// docs/CELLS_DESIGN.md §4: Free after 30–60 s idle, paid later, Always on never.
    #[test]
    fn idle_time_follows_the_design() {
        assert!((30_000..=60_000).contains(&idle_ms(Plan::Free, false)));
        for plan in [Plan::Small, Plan::Plus, Plan::Pro, Plan::Max] {
            assert!(idle_ms(plan, false) > idle_ms(Plan::Free, false), "{plan:?}");
            assert_eq!(idle_ms(plan, false), IDLE_PAID_MS, "paid tariffs share one idle time: under pressure they go by age");
            assert_eq!(idle_ms(plan, true), spark_proto::evict::IDLE_NEVER);
        }
        assert!(IDLE_PAID_MS < spark_proto::evict::IDLE_NEVER);
    }

    #[test]
    fn absurd_limits_are_refused() {
        let ok = limits(Plan::Max);
        assert!(ok.validate().is_ok());
        assert!(SparkLimits { mem_mb: 1_000_000_000, ..ok }.validate().is_err());
        assert!(SparkLimits { concurrency: 0, ..ok }.validate().is_err());
        assert!(SparkLimits { cpu_ms_per_call: 0, ..ok }.validate().is_err());
        assert!(SparkLimits { wall_s_per_call: 1_000_000, ..ok }.validate().is_err());
        assert!(SparkLimits { body_max: 1 << 30, ..ok }.validate().is_err());
        assert!(SparkLimits { calls_per_month: 0, ..ok }.validate().is_err());
        assert!(SparkLimits { rps: 0, ..ok }.validate().is_err());
        assert!(SparkLimits { sparks: 0, ..ok }.validate().is_err());
    }
}
