// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The node's Roughtime rounds (GAPS D5, docs/NODE_CLOCK.md «Roughtime»).
//!
//! The servers are pinned at build time (`SPARK_TIME_SERVERS`, cell-system/Makefile: name, address,
//! port, wire version, long-term key). A round asks every one of them at once: the manager builds
//! each request with a fresh RDRAND nonce (`uno_roughtime::request`), the fetch PD only carries the
//! datagram there and the answer back (`K_TIME_ASK` / `K_TIME_ANSWER`), netlog lets UDP through to
//! exactly these servers and only their one answer each. The manager verifies every answer itself
//! (`uno_roughtime::verify`: the signature chain to the pinned key, our nonce in the signed tree)
//! and times it with its own counter — when it put the request on the ring and when it took the
//! answer off — so the fetch PD can delay or drop answers but neither forge nor shift them. At
//! least two verified answers must agree ([`uno_roughtime::agree`], and more than half of those
//! that answered) before the clock policy (`uno_clock::policy`) hears of it.
//!
//! Rounds: every [`ROUND_MS`] after one that agreed; after one that did not, again in
//! [`RETRY_FIRST_MS`], doubling up to [`RETRY_MAX_MS`]; a large forward step waits for a second
//! round [`CONFIRM_AFTER_MS`] later. One line on the console per round.
//!
//! When nothing answers (the hoster blocks UDP, the servers are gone) the node is no worse off
//! than without Roughtime: the RTC at boot is shown at once and the gateway's rule runs as before
//! (`uno_clock::policy`, «the gateway's rule»); after [`UNREACHABLE_AFTER`] failed rounds in a row
//! `clock_rt_unreachable` is 1 and the console says so once, and again when they come back.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use uno_clock::policy::{Rt, Rule, FIX_TTL_MS};
use uno_roughtime::{Bad, Interval, Server, REQUEST_LEN};

use crate::{clock, fetch, log, SyncCell};

/// After a round that agreed, the next one this much later.
pub const ROUND_MS: u64 = 600_000;
/// After one that did not, this soon — doubling while they keep failing, at most [`RETRY_MAX_MS`].
pub const RETRY_FIRST_MS: u64 = 3_000;
pub const RETRY_MAX_MS: u64 = 300_000;
/// A forward step that needs a second round ([`uno_clock::policy::CONFIRM_MS`]) gets it this soon.
pub const CONFIRM_AFTER_MS: u64 = 30_000;
/// Each server's answer is awaited this long (the fetch PD's wait); the round ends [`GRACE_MS`] later.
pub const WAIT_MS: u64 = 3_000;
const GRACE_MS: u64 = 500;
/// So many failed rounds in a row and the servers count as unreachable (said once, in Stats).
pub const UNREACHABLE_AFTER: u64 = 3;
/// So many verified answers must agree, at least.
pub const MIN_AGREE: usize = 2;
/// Rounds in a row a server's answer is not signed by its pinned key before the console says,
/// once, that its key has likely changed (a key change is caught in the node's log).
pub const KEY_BAD_AFTER: u32 = 3;

/// The image's servers (cell-system/Makefile `SPARK_TIME_SERVERS`; none — no Roughtime).
const SERVERS: Option<&str> = option_env!("SPARK_TIME_SERVERS");

enum Got {
    Waiting,
    /// No answer in time, or the fetch PD could not send the request (`refused`).
    Silent { refused: bool },
    Bad(Bad),
    Good(Interval),
}

struct Ask {
    id: Option<u64>,
    req: [u8; REQUEST_LEN],
    sent: u64,
    got: Got,
}

struct Round {
    started: u64,
    asks: Vec<Ask>,
}

#[derive(Default, Clone, Copy)]
struct Stats {
    rounds_ok: u64,
    rounds_failed: u64,
    failed_in_row: u64,
    bad: u64,
    silent: u64,
    late: u64,
    last_sync_unix_s: u64,
    last_agree: u64,
    last_answered: u64,
    last_off_ms: i64,
    /// the manager's ms of the last agreement (0 — never)
    last_sync_mono: u64,
    /// `UNREACHABLE_AFTER` failed rounds in a row: said, until one agrees
    unreachable: bool,
}

struct Times {
    servers: Vec<Server>,
    round: Option<Round>,
    next: u64,
    retry: u64,
    st: Stats,
    /// The clock's rule as last seen (a change is said on the console).
    rule: Rule,
    /// Per server: rounds in a row its answer failed the pinned key (`Bad::Delegation`), and
    /// whether the console was told (said once until it verifies again).
    key_bad: Vec<(u32, bool)>,
}

// One thread; set once at start-up (or never: no servers, or no fetch PD in this image).
static TIMES: SyncCell<Option<Times>> = SyncCell(UnsafeCell::new(None));

fn times() -> Option<&'static mut Times> {
    unsafe { (*TIMES.0.get()).as_mut() }
}

/// At start-up, after `fetch::init`: the servers, when the image has some and a fetch PD to ask
/// them through. Without: the gateway's rule only, as before Roughtime.
pub(crate) fn init() {
    let Some(list) = SERVERS.filter(|s| !s.trim().is_empty()) else { return };
    if !fetch::present() {
        log("cellmgr: clock: time servers configured but no fetch PD in this image: no Roughtime\n");
        return;
    }
    let servers = match uno_roughtime::parse_servers(list) {
        Ok(v) if v.len() >= MIN_AGREE => v,
        Ok(_) => {
            log("cellmgr: clock: fewer than 2 time servers configured: no Roughtime (one alone is never trusted)\n");
            return;
        }
        Err(e) => {
            log(&format!("cellmgr: clock: the time servers do not parse ({e}): no Roughtime\n"));
            return;
        }
    };
    let names: Vec<&str> = servers.iter().map(|s| s.name.as_str()).collect();
    log(&format!("cellmgr: clock: Roughtime servers {} ({} must agree), every {} min\n", names.join(" "), MIN_AGREE, ROUND_MS / 60_000));
    unsafe { *TIMES.0.get() = Some(Times { key_bad: alloc::vec![(0, false); servers.len()], servers, round: None, next: 0, retry: RETRY_FIRST_MS, st: Stats::default(), rule: Rule::Gateway }) };
}

/// The rounds' own time: starts one when it is due, ends the one under way when every server has
/// answered or its time is up. The next moment it has work (TSC ticks).
pub(crate) fn tick() -> Option<u64> {
    if times()?.round.is_some() {
        fetch::drain(); // the answers waiting in the ring come in through `answer`
    }
    let t = times()?;
    let now = clock::mono_ms();
    if let Some(r) = &t.round {
        if now >= r.started + WAIT_MS + GRACE_MS || r.asks.iter().all(|a| !matches!(a.got, Got::Waiting)) {
            finish(t, now);
        }
    }
    if t.round.is_none() && now >= t.next {
        start(t);
    }
    let rule = clock::rule();
    if rule != t.rule {
        if rule == Rule::Gateway {
            log(&format!(
                "cellmgr: clock: no Roughtime agreement for {} h: running on the gateway's rule (RTC + gateway agreement, as before)\n",
                FIX_TTL_MS / 3_600_000
            ));
        }
        t.rule = rule;
    }
    let at = t.round.as_ref().map_or(t.next, |r| r.started + WAIT_MS + GRACE_MS);
    Some(at.saturating_mul((unsafe { crate::eng_freq() } / 1000).max(1)))
}

fn start(t: &mut Times) {
    let mut asks = Vec::with_capacity(t.servers.len());
    let started = clock::mono_ms();
    for s in &t.servers {
        let nonce = crate::seed();
        let req = uno_roughtime::request(s, &nonce);
        let sent = clock::mono_ms();
        let id = fetch::time_ask(s.ip, s.port, WAIT_MS, &req);
        let got = if id.is_some() { Got::Waiting } else { Got::Silent { refused: true } };
        asks.push(Ask { id, req, sent, got });
    }
    t.round = Some(Round { started, asks });
}

/// The fetch PD's word about request `id` (`K_TIME_ANSWER`, past its gate): `a` how it went, the
/// answer in `v`. Only for a request of the round under way, once; everything else is late.
pub(crate) fn answer(id: u64, a: u64, v: &[u8]) {
    let recv = clock::mono_ms();
    let Some(t) = times() else { return };
    let Some(r) = t.round.as_mut() else {
        t.st.late += 1;
        return;
    };
    let Some(i) = r.asks.iter().position(|x| x.id == Some(id) && matches!(x.got, Got::Waiting)) else {
        t.st.late += 1;
        return;
    };
    let ask = &mut r.asks[i];
    ask.got = match a {
        spark_bmsg::TIME_ANSWERED => match uno_roughtime::verify(&t.servers[i], &ask.req, v) {
            // timed by our own counter: put on the ring .. taken off it (never the fetch PD's)
            Ok(reply) => Got::Good(uno_roughtime::window(&reply, ask.sent, recv)),
            Err(b) => {
                t.st.bad += 1;
                Got::Bad(b)
            }
        },
        spark_bmsg::TIME_REFUSED => Got::Silent { refused: true },
        _ => Got::Silent { refused: false },
    };
}

fn finish(t: &mut Times, now: u64) {
    let Some(r) = t.round.take() else { return };
    let ws: Vec<Interval> = r.asks.iter().filter_map(|a| if let Got::Good(w) = a.got { Some(w) } else { None }).collect();
    let n = t.servers.len();
    let mut silent = Vec::new();
    let mut bad = Vec::new();
    for (a, s) in r.asks.iter().zip(&t.servers) {
        match &a.got {
            Got::Waiting | Got::Silent { refused: false } => silent.push(s.name.clone()),
            Got::Silent { refused: true } => silent.push(format!("{} (not sent)", s.name)),
            Got::Bad(b) => bad.push(format!("{} ({b:?})", s.name)),
            Got::Good(_) => {}
        }
    }
    t.st.silent += silent.len() as u64;
    for ((a, s), kb) in r.asks.iter().zip(&t.servers).zip(t.key_bad.iter_mut()) {
        match a.got {
            Got::Bad(Bad::Delegation) => {
                kb.0 = kb.0.saturating_add(1);
                if kb.0 >= KEY_BAD_AFTER && !kb.1 {
                    kb.1 = true;
                    log(&format!(
                        "cellmgr: clock: time server {}: its answers are not signed by the pinned key ({} rounds in a row) - its key changed? Left out of the agreement until the image has the new key (SPARK_TIME_SERVERS, docs/NODE_CLOCK.md)\n",
                        s.name, kb.0
                    ));
                }
            }
            Got::Good(_) => {
                if kb.1 {
                    log(&format!("cellmgr: clock: time server {}: its answers verify against the pinned key again\n", s.name));
                }
                *kb = (0, false);
            }
            _ => {}
        }
    }
    let mut others = String::new();
    if !silent.is_empty() {
        others.push_str(&format!("; silent: {}", silent.join(" ")));
    }
    if !bad.is_empty() {
        others.push_str(&format!("; bad: {}", bad.join(" ")));
    }
    let Some(ag) = uno_roughtime::agree(&ws, MIN_AGREE) else {
        t.st.rounds_failed += 1;
        t.st.failed_in_row += 1;
        t.next = now + t.retry;
        if t.st.failed_in_row >= UNREACHABLE_AFTER && !t.st.unreachable {
            t.st.unreachable = true;
            log(&format!(
                "cellmgr: clock: Roughtime unreachable ({} rounds in a row without agreement; UDP blocked or the servers gone?): {}\n",
                t.st.failed_in_row,
                if clock::rule() == Rule::Roughtime {
                    format!("keeping the servers' last time within its bound for up to {} h, then the gateway's rule", FIX_TTL_MS / 3_600_000)
                } else {
                    String::from("running on the gateway's rule (RTC + gateway agreement, as before)")
                }
            ));
        }
        let bound = clock::bound_ms().map_or(String::from("on the gateway's rule"), |b| format!("keeping the servers' last time, bound ±{b} ms"));
        if t.st.failed_in_row <= 4 || t.st.failed_in_row % 16 == 0 {
            log(&format!(
                "cellmgr: clock: roughtime round failed: {}/{} answered, no agreement{}; next try in {} s, {}; rounds {} ok {} failed, bad answers {}\n",
                ws.len(),
                n,
                others,
                t.retry / 1000,
                bound,
                t.st.rounds_ok,
                t.st.rounds_failed,
                t.st.bad
            ));
        }
        t.retry = (t.retry * 2).min(RETRY_MAX_MS);
        return;
    };
    let (rt, off) = clock::roughtime(ag.at.lo, ag.at.hi);
    t.st.rounds_ok += 1;
    if t.st.unreachable {
        log(&format!("cellmgr: clock: Roughtime reachable again after {} failed rounds\n", t.st.failed_in_row));
    }
    t.st.unreachable = false;
    t.st.failed_in_row = 0;
    t.st.last_sync_mono = now.max(1);
    t.rule = clock::rule();
    t.retry = RETRY_FIRST_MS;
    t.st.last_agree = ag.agree as u64;
    t.st.last_answered = ag.answered as u64;
    t.st.last_off_ms = off.unwrap_or(0);
    let what = match rt {
        Rt::Kept => String::from("kept"),
        Rt::Stepped { step_ms } => format!("stepped {step_ms:+} ms"),
        Rt::Slewing { step_ms } => format!("slewing back {} ms", step_ms.unsigned_abs()),
        Rt::Confirm { step_ms } => format!("a step of {step_ms:+} ms waits for the next round to confirm"),
    };
    t.next = now + if matches!(rt, Rt::Confirm { .. }) { CONFIRM_AFTER_MS } else { ROUND_MS };
    if !matches!(rt, Rt::Confirm { .. }) {
        t.st.last_sync_unix_s = clock::now_ns() / 1_000_000_000;
    }
    log(&format!(
        "cellmgr: clock: roughtime {}/{} agree{}, offset {}, {}, bound ±{} ms, last sync unix {} s, rounds {} ok {} failed, bad answers {}\n",
        ag.agree,
        n,
        others,
        off.map_or(String::from("none (no time before)"), |o| format!("{o:+} ms")),
        what,
        clock::bound_ms().unwrap_or(0),
        t.st.last_sync_unix_s,
        t.st.rounds_ok,
        t.st.rounds_failed,
        t.st.bad
    ));
}

/// For Stats (all 0 without Roughtime): the last agreement's time (unix s), how many agreed of
/// how many answered, the node's offset from it then (|ms|, and 1 if it was ahead), rounds that
/// agreed and that did not, answers that did not verify, servers silent, words that came late;
/// `clock_rt_unreachable` — 1: the last [`UNREACHABLE_AFTER`] rounds or more failed (with
/// `clock_rule` 2 the node runs on the gateway's rule); `clock_sync_age_s` — since the last
/// agreement (since boot if none).
pub(crate) fn stats() -> [(&'static [u8], u64); 12] {
    let st = times().map(|t| t.st).unwrap_or_default();
    let age = clock::mono_ms().saturating_sub(st.last_sync_mono) / 1000;
    [
        (b"clock_sync_unix_s", st.last_sync_unix_s),
        (b"clock_sync_agree", st.last_agree),
        (b"clock_sync_answered", st.last_answered),
        (b"clock_sync_off_ms", st.last_off_ms.unsigned_abs()),
        (b"clock_sync_ahead", (st.last_off_ms > 0) as u64),
        (b"clock_sync_rounds", st.rounds_ok),
        (b"clock_sync_fails", st.rounds_failed),
        (b"clock_sync_bad", st.bad),
        (b"clock_sync_silent", st.silent),
        (b"clock_sync_late", st.late),
        (b"clock_rt_unreachable", st.unreachable as u64),
        (b"clock_sync_age_s", if times().is_some() { age } else { 0 }),
    ]
}
