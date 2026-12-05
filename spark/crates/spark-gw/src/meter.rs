// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-account metering: monthly calls, CPU-ms, KV operations, concurrency (docs/S1_DESIGN.md §8.2).
//!
//! One process, counters in memory. This is the whole of metering for a gateway without a console
//! (dev, tests): the monthly limit is checked here against `plan.rs`. With a console attached
//! (`crate::console`, docs/S2_CONSOLE_LINK.md) the monthly quota comes as leases and usage goes
//! out in batches; this meter then keeps what stays local to a gateway: concurrency, the monthly
//! KV quota and the running totals.

use crate::plan::{Plan, SparkLimits, limits};
use spark_proto::{Outcome, Usage};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Default)]
pub struct AccountUsage {
    pub calls: u64,
    /// CPU charged to the customer: guest code ([`billed_cpu_us`]).
    pub cpu_us: u64,
    /// CPU of the start-up (cold start: runtime start in a cold cell, instance creation) of the
    /// account's calls. Always counted, for our own metrics; part of `cpu_us` only if the
    /// gateway's switch says so (`plan::CHARGE_START_CPU`).
    pub start_cpu_us: u64,
    pub wall_us: u64,
    pub io_wait_us: u64,
    pub kv_reads: u64,
    pub kv_writes: u64,
    /// Calls bought on top of the plan this period (boosts, then balance with PAYG). Set by the console.
    pub extra_calls: u64,
    pub in_flight: u32,
    pub cpu_limit_hits: u64,
    pub errors: u64,
    /// Bytes sent out for the account: responses to clients and outgoing `fetch` requests.
    pub egress_bytes: u64,
    /// Admitted invocations that never reached customer code (no cell): not calls, not billed.
    pub unavailable: u64,
    /// Of `calls`: those the seL4 node's own HTTPS entry served, with no gateway on their path
    /// (docs/EDGE_CELLS.md, limits; added by `Gateway::edge_sync`).
    pub edge_calls: u64,
    /// Requests the node's entry refused for the account's limits: the rate, or the calls of the
    /// gateway's grant. Not calls.
    pub edge_rate_limited: u64,
    pub edge_quota: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// Monthly calls used up and no boosts / PAYG: 429 `limit_exhausted`.
    LimitExhausted,
    /// Concurrency limit reached: 503 (S2: short queue first).
    Concurrency,
}

/// The CPU (µs) one call is charged: the guest's, plus the start-up only if `charge_start` (the
/// gateway's one switch, `plan::CHARGE_START_CPU`). The same figure goes to the local meter and
/// to the console's usage batches.
pub fn billed_cpu_us(usage: &Usage, charge_start: bool) -> u64 {
    usage.cpu_us + if charge_start { usage.start_cpu_us() } else { 0 }
}

#[derive(Default)]
pub struct Meter {
    accounts: Mutex<HashMap<u64, AccountUsage>>,
}

/// Held while an invocation runs; releases the concurrency slot on drop.
pub struct Ticket {
    meter: Arc<Meter>,
    account: u64,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut m = self.meter.accounts.lock().unwrap();
        if let Some(a) = m.get_mut(&self.account) {
            a.in_flight = a.in_flight.saturating_sub(1);
        }
    }
}

impl Meter {
    /// `concurrency`: the plan's, or lower (a front's ceiling, `CallCaps`).
    pub fn admit(self: &Arc<Self>, account: u64, plan: Plan, concurrency: u32) -> Result<Ticket, Reject> {
        let l = limits(plan);
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        if a.calls >= l.calls_per_month + a.extra_calls {
            return Err(Reject::LimitExhausted);
        }
        if a.in_flight >= l.concurrency.min(concurrency) {
            return Err(Reject::Concurrency);
        }
        a.in_flight += 1;
        Ok(Ticket { meter: self.clone(), account })
    }

    /// Only the concurrency slot: the monthly quota was already taken from a console lease, and
    /// the limit is the one the lease carried.
    pub fn admit_slot(self: &Arc<Self>, account: u64, concurrency: u32) -> Result<Ticket, Reject> {
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        if a.in_flight >= concurrency {
            return Err(Reject::Concurrency);
        }
        a.in_flight += 1;
        Ok(Ticket { meter: self.clone(), account })
    }

    /// An invocation counts as a call if it reached customer code (docs/S1_DESIGN.md §8.2).
    /// `Outcome::Unavailable` — the cell system had no cell, nothing ran — is not a call.
    pub fn billed(outcome: Outcome) -> bool {
        outcome != Outcome::Unavailable
    }

    /// `cpu_us`: what the call is charged ([`billed_cpu_us`]).
    pub fn record(&self, account: u64, usage: &Usage, cpu_us: u64, outcome: Outcome, egress_bytes: u64) {
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        if !Self::billed(outcome) {
            a.unavailable += 1;
            return;
        }
        a.calls += 1;
        a.cpu_us += cpu_us;
        a.start_cpu_us += usage.start_cpu_us();
        a.wall_us += usage.wall_us;
        a.io_wait_us += usage.io_wait_us;
        a.egress_bytes += egress_bytes;
        match outcome {
            Outcome::Ok => {}
            Outcome::CpuLimit => a.cpu_limit_hits += 1,
            _ => a.errors += 1,
        }
    }

    /// What the node's entry served for `account` (one deploy's counts since the last sync): calls
    /// and their CPU, time and egress as if they had come through here.
    pub fn record_edge(&self, account: u64, u: &spark_proto::EdgeUse) {
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        a.calls += u.calls;
        a.edge_calls += u.calls;
        a.cpu_us += u.cpu_us;
        a.wall_us += u.wall_us;
        a.egress_bytes += u.egress_bytes;
        a.cpu_limit_hits += u.cpu_limit;
        a.errors += u.errors;
        a.unavailable += u.unavailable;
        a.edge_rate_limited += u.rate_limited;
        a.edge_quota += u.quota;
    }

    /// The KV operations of the node's entry for `account` (GAPS D1): its KV reads and writes this
    /// period, as the gateway's own path counts them ([`Meter::kv_op`]).
    pub fn record_edge_kv(&self, account: u64, reads: u64, writes: u64) {
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        a.kv_reads = a.kv_reads.saturating_add(reads);
        a.kv_writes = a.kv_writes.saturating_add(writes);
    }

    /// KV reads and writes `account` has left this period under `l`.
    pub fn kv_left(&self, account: u64, l: &SparkLimits) -> (u64, u64) {
        let a = self.snapshot(account);
        (l.kv_reads_per_month.saturating_sub(a.kv_reads), l.kv_writes_per_month.saturating_sub(a.kv_writes))
    }

    /// Calls `account` has left this period on `plan` (boosts and PAYG included).
    pub fn calls_left(&self, account: u64, plan: Plan) -> u64 {
        let a = self.snapshot(account);
        (limits(plan).calls_per_month + a.extra_calls).saturating_sub(a.calls)
    }

    /// Count one KV operation against the monthly KV quota.
    pub fn kv_op(&self, account: u64, l: &SparkLimits, write: bool) -> bool {
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        if write {
            if a.kv_writes >= l.kv_writes_per_month {
                return false;
            }
            a.kv_writes += 1;
        } else {
            if a.kv_reads >= l.kv_reads_per_month {
                return false;
            }
            a.kv_reads += 1;
        }
        true
    }

    /// Console hook: boosts or a PAYG top-up added `n` calls.
    pub fn add_extra_calls(&self, account: u64, n: u64) {
        self.accounts.lock().unwrap().entry(account).or_default().extra_calls += n;
    }

    /// Work of the front that is not an invocation but is charged as `n` calls of this period (a
    /// build of `POST /v1/run` in spark-serve): it counts against the monthly calls like them.
    pub fn charge_calls(&self, account: u64, n: u64) {
        let mut m = self.accounts.lock().unwrap();
        let a = m.entry(account).or_default();
        a.calls = a.calls.saturating_add(n);
    }

    /// Dev/test hook: pretend `n` calls were already made this period.
    pub fn preload_calls(&self, account: u64, n: u64) {
        self.accounts.lock().unwrap().entry(account).or_default().calls += n;
    }

    pub fn snapshot(&self, account: u64) -> AccountUsage {
        self.accounts.lock().unwrap().get(&account).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Plan;

    #[test]
    fn the_node_entry_counts_are_calls_of_the_account() {
        let m = Meter::default();
        let month = limits(Plan::Free).calls_per_month;
        m.preload_calls(9, month - 10);
        let u = spark_proto::EdgeUse { deploy: 4, calls: 7, ok: 6, cpu_limit: 1, cpu_us: 900, wall_us: 2000, egress_bytes: 50, rate_limited: 3, quota: 2, unavailable: 1, ..Default::default() };
        m.record_edge(9, &u);
        let a = m.snapshot(9);
        assert_eq!((a.calls, a.edge_calls, a.cpu_us, a.cpu_limit_hits, a.unavailable, a.edge_rate_limited, a.edge_quota), (month - 3, 7, 900, 1, 1, 3, 2));
        assert_eq!(m.calls_left(9, Plan::Free), 3);
        m.add_extra_calls(9, 5);
        assert_eq!(m.calls_left(9, Plan::Free), 8);
        m.record_edge(9, &spark_proto::EdgeUse { calls: 20, ..u });
        assert_eq!(m.calls_left(9, Plan::Free), 0, "over by what the node served between grants: none left, not a wrap");
    }

    #[test]
    fn an_invocation_that_never_ran_is_not_a_call() {
        let m = Arc::new(Meter::default());
        let u = Usage { cpu_us: 700, wall_us: 900, ..Usage::default() };
        m.record(1, &u, 700, Outcome::Ok, 100);
        m.record(1, &u, 700, Outcome::Trap, 10);
        m.record(1, &u, 700, Outcome::CpuLimit, 10);
        m.record(1, &Usage::default(), 0, Outcome::Unavailable, 55);
        let a = m.snapshot(1);
        assert_eq!((a.calls, a.cpu_us, a.errors, a.cpu_limit_hits, a.egress_bytes, a.unavailable), (3, 2100, 1, 1, 120, 1));
    }

    #[test]
    fn start_up_cpu_is_counted_apart_and_charged_only_by_the_switch() {
        // In-process: the start-up is the instance creation. A seL4 cell: the kernel's figure for
        // the whole cell minus the guest's.
        let local = Usage { cpu_us: 700, instantiate_us: 11_000, init_us: 50, ..Usage::default() };
        let cell = Usage { cpu_us: 700, instantiate_us: 9_000, cell_cpu_us: 12_700, ..Usage::default() };
        assert_eq!((local.start_cpu_us(), cell.start_cpu_us()), (11_000, 12_000));
        assert_eq!((billed_cpu_us(&local, false), billed_cpu_us(&cell, false)), (700, 700), "by default the customer pays for guest code only");
        assert_eq!((billed_cpu_us(&local, true), billed_cpu_us(&cell, true)), (11_700, 12_700));

        let m = Arc::new(Meter::default());
        m.record(1, &local, billed_cpu_us(&local, false), Outcome::Ok, 0);
        m.record(1, &cell, billed_cpu_us(&cell, false), Outcome::Ok, 0);
        let a = m.snapshot(1);
        assert_eq!((a.calls, a.cpu_us, a.start_cpu_us), (2, 1400, 23_000));
        m.record(2, &local, billed_cpu_us(&local, true), Outcome::Ok, 0);
        let b = m.snapshot(2);
        assert_eq!((b.cpu_us, b.start_cpu_us), (11_700, 11_000), "charged or not, the start-up counter is the same");
    }

    #[test]
    fn slot_admission_uses_the_given_limit_and_ignores_the_monthly_counter() {
        let m = Arc::new(Meter::default());
        m.preload_calls(1, 5_000_000);
        assert_eq!(m.admit(1, Plan::Free, u32::MAX).err(), Some(Reject::LimitExhausted), "local mode: the meter checks the month");
        let t1 = m.admit_slot(1, 2).ok().expect("slot 1");
        let _t2 = m.admit_slot(1, 2).ok().expect("slot 2");
        assert_eq!(m.admit_slot(1, 2).err(), Some(Reject::Concurrency));
        drop(t1);
        assert!(m.admit_slot(1, 2).is_ok());
    }

    /// The seL4 preview's `SPARK_ACCOUNT_CONCURRENCY=2`: the third call of an account in flight is
    /// refused, another account is not affected, and a finished call frees its place.
    #[test]
    fn a_front_cap_below_the_plan_limits_calls_in_flight_per_account() {
        let m = Arc::new(Meter::default());
        let a1 = m.admit(1, Plan::Free, 2).ok().expect("1st");
        let _a2 = m.admit(1, Plan::Free, 2).ok().expect("2nd");
        assert_eq!(m.admit(1, Plan::Free, 2).err(), Some(Reject::Concurrency));
        assert!(m.admit(2, Plan::Free, 2).is_ok(), "another account");
        drop(a1);
        assert!(m.admit(1, Plan::Free, 2).is_ok());
    }
}
