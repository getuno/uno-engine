// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean exit IP's guard without a clock of its own: the rules of the gateway's
//! `spark_gw::exit_ip::ExitGuard`, for the seL4 node's manager, which sends an app's requests
//! through an exit address itself. Time comes in as milliseconds and the UTC day as a number;
//! the state is in memory — a restart forgets the day's count, which only errs towards the client
//! (as on the gateway).
//!
//! The figures come from the gateway with the deploy's policy ([`Figures::to_text`] /
//! [`Figures::parse`], the hidden variable `__UNO_EXIT_GUARD`), the daily number already the
//! one of the app's plan.
#![no_std]
extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};

/// The guard's figures (the gateway's `ExitLimits`, the plan's daily number picked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Figures {
    /// Requests a UTC day through the shared address, this account.
    pub pool_day: u32,
    /// Requests in flight at once per account, through the shared address / the account's own.
    pub pool_inflight: u32,
    pub own_inflight: u32,
    /// More than `fanout_hosts` different sites within `fanout_window_ms` through the shared
    /// address closes it to the account for `fanout_block_ms`.
    pub fanout_hosts: u32,
    pub fanout_window_ms: u64,
    pub fanout_block_ms: u64,
    /// Requests a UTC day through the shared address of one country, all accounts (0 — no ceiling).
    pub pool_day_total: u32,
}

impl Default for Figures {
    /// The gateway's defaults, Free's daily number.
    fn default() -> Figures {
        Figures { pool_day: 500, pool_inflight: 2, own_inflight: 16, fanout_hosts: 30, fanout_window_ms: 600_000, fanout_block_ms: 3_600_000, pool_day_total: 20_000 }
    }
}

impl Figures {
    /// `pool_day pool_inflight own_inflight fanout_hosts fanout_window_s fanout_block_s pool_day_total`.
    pub fn to_text(&self) -> String {
        format!(
            "{} {} {} {} {} {} {}",
            self.pool_day,
            self.pool_inflight,
            self.own_inflight,
            self.fanout_hosts,
            self.fanout_window_ms / 1000,
            self.fanout_block_ms / 1000,
            self.pool_day_total
        )
    }

    /// [`Figures::to_text`] back; anything else — `None` (the caller keeps the defaults).
    pub fn parse(t: &[u8]) -> Option<Figures> {
        let t = core::str::from_utf8(t).ok()?;
        let mut n = t.split(' ').map(|x| x.parse::<u64>().ok());
        let mut next = || n.next().flatten();
        let small = |v: u64| u32::try_from(v).ok();
        let f = Figures {
            pool_day: small(next()?)?,
            pool_inflight: small(next()?)?,
            own_inflight: small(next()?)?,
            fanout_hosts: small(next()?)?,
            fanout_window_ms: next()?.checked_mul(1000)?,
            fanout_block_ms: next()?.checked_mul(1000)?,
            pool_day_total: small(next()?)?,
        };
        next().is_none().then_some(f)
    }
}

/// Why a request may not go: `Limit` (a number is used up, for a while) or `Denied` (never so),
/// and the line for the app's log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub limit: bool,
    pub line: String,
}

impl Refusal {
    fn limit(line: String) -> Refusal {
        Refusal { limit: true, line }
    }
}

#[derive(Default)]
struct Acct {
    day: u64,
    pool_used: u32,
    pool_inflight: u32,
    own_inflight: u32,
    /// Sites seen through the pool in the current window, with the last time (ms).
    hosts: BTreeMap<String, u64>,
    blocked_until: Option<u64>,
}

/// An alert for the admins (the gateway's `ExitEvent`: `fanout`, `pool_total`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub account: u64,
    pub kind: &'static str,
    pub detail: String,
}

/// Accounts this node keeps state for at most; past it the idle ones go first.
const ACCOUNTS_MAX: usize = 4096;
/// Sites per account in the fan-out window at most (the rule closes the pool long before).
const HOSTS_MAX: usize = 1024;

#[derive(Default)]
pub struct Guard {
    accts: BTreeMap<u64, Acct>,
    /// Per country: (UTC day, requests through the shared address that day, alert sent).
    totals: BTreeMap<String, (u64, u32, bool)>,
}

impl Guard {
    pub const fn new() -> Guard {
        Guard { accts: BTreeMap::new(), totals: BTreeMap::new() }
    }

    /// Lets one request through the exit address in `country` (`own`: the account's, else Uno's
    /// shared one) or says why not; an admitted one holds its place among the account's requests
    /// in flight until [`Guard::release`]. `now_ms`: a monotonic clock, `day`: the UTC day.
    #[allow(clippy::too_many_arguments)]
    pub fn admit(&mut self, f: &Figures, account: u64, own: bool, country: &str, method: &str, host: &str, now_ms: u64, day: u64) -> (Result<(), Refusal>, Option<Event>) {
        if !self.accts.contains_key(&account) && self.accts.len() >= ACCOUNTS_MAX {
            let idle = self.accts.iter().find(|(_, a)| a.pool_inflight == 0 && a.own_inflight == 0 && a.blocked_until.is_none_or(|u| u <= now_ms)).map(|(k, _)| *k);
            match idle {
                Some(k) => {
                    self.accts.remove(&k);
                }
                None => return (Err(Refusal::limit(format!("exit ip {country}: too many accounts use exit addresses on this node right now; try again in a minute"))), None),
            }
        }
        let st = self.accts.entry(account).or_default();
        if st.day != day {
            st.day = day;
            st.pool_used = 0;
        }
        if own {
            if st.own_inflight >= f.own_inflight {
                return (Err(Refusal::limit(format!("exit ip {country}: {} requests through your address are already in flight, the most at once", f.own_inflight))), None);
            }
            st.own_inflight += 1;
            return (Ok(()), None);
        }
        if !matches!(method, "GET" | "HEAD") {
            return (
                Err(Refusal {
                    limit: false,
                    line: format!("exit ip {country}: Uno's shared address only reads pages (GET, HEAD); a {method} — signing in, sending a form — needs your own address: a computer with a Clean exit IP in {country} (https://console.uno.place/llms.txt, \"Clean exit IP\")"),
                }),
                None,
            );
        }
        if let Some(until) = st.blocked_until.filter(|u| *u > now_ms) {
            let mins = (until - now_ms).div_ceil(60_000);
            return (Err(Refusal::limit(format!("exit ip {country}: the shared address is closed to this account for {mins} more min — too many different sites in a short time"))), None);
        }
        st.blocked_until = None;
        st.hosts.retain(|_, t| now_ms.saturating_sub(*t) < f.fanout_window_ms);
        let host = host.to_ascii_lowercase();
        let new_host = !st.hosts.contains_key(&host);
        let window_min = f.fanout_window_ms / 60_000;
        if st.pool_used >= f.pool_day {
            return (
                Err(Refusal::limit(format!(
                    "exit ip {country}: {} requests through Uno's shared address today, this account's limit; it resets at 00:00 UTC. More: your own address — a computer with a Clean exit IP in {country}",
                    f.pool_day
                ))),
                None,
            );
        }
        if new_host && (st.hosts.len() >= f.fanout_hosts as usize || st.hosts.len() >= HOSTS_MAX) {
            st.blocked_until = Some(now_ms + f.fanout_block_ms);
            let mins = f.fanout_block_ms / 60_000;
            let ev = Event { account, kind: "fanout", detail: format!("{} different sites in {window_min} min through the shared {country} address; closed for {mins} min", st.hosts.len() + 1) };
            return (Err(Refusal::limit(format!("exit ip {country}: more than {} different sites in {window_min} min through the shared address; it is closed to this account for {mins} min", f.fanout_hosts))), Some(ev));
        }
        if st.pool_inflight >= f.pool_inflight {
            return (Err(Refusal::limit(format!("exit ip {country}: {} requests through the shared address are already in flight, the most at once", f.pool_inflight))), None);
        }
        let t = self.totals.entry(country.to_string()).or_insert((day, 0, false));
        if t.0 != day {
            *t = (day, 0, false);
        }
        if f.pool_day_total > 0 && t.1 >= f.pool_day_total {
            let ev = (!t.2).then(|| Event { account, kind: "pool_total", detail: format!("the shared {country} address reached {} requests today (all accounts); closed until 00:00 UTC", f.pool_day_total) });
            t.2 = true;
            return (
                Err(Refusal::limit(format!(
                    "exit ip {country}: Uno's shared address in {country} is at its limit for today (all accounts); it resets at 00:00 UTC. Without waiting: your own address — a computer with a Clean exit IP in {country}"
                ))),
                ev,
            );
        }
        t.1 += 1;
        st.pool_used += 1;
        st.pool_inflight += 1;
        st.hosts.insert(host, now_ms);
        (Ok(()), None)
    }

    /// An admitted request is over (answered, refused on the way, cancelled).
    pub fn release(&mut self, account: u64, own: bool) {
        if let Some(st) = self.accts.get_mut(&account) {
            let n = if own { &mut st.own_inflight } else { &mut st.pool_inflight };
            *n = n.saturating_sub(1);
        }
    }

    /// Requests through the shared address the account made on `day`.
    pub fn pool_used(&self, account: u64, day: u64) -> u32 {
        self.accts.get(&account).filter(|s| s.day == day).map_or(0, |s| s.pool_used)
    }
}

/// The host of a URL as the guard counts sites: lower case, no user, no port.
pub fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = if auth.starts_with('[') { auth.split_once(']').map_or(auth, |(h, _)| h).trim_start_matches('[') } else { auth.split(':').next().unwrap_or("") };
    host.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 20_000;

    fn f() -> Figures {
        Figures { pool_day: 5, pool_inflight: 2, own_inflight: 3, fanout_hosts: 3, fanout_window_ms: 600_000, fanout_block_ms: 3_600_000, pool_day_total: 7 }
    }

    fn ok(r: (Result<(), Refusal>, Option<Event>)) -> bool {
        r.0.is_ok()
    }

    #[test]
    fn figures_go_as_text_and_back() {
        let x = f();
        assert_eq!(Figures::parse(x.to_text().as_bytes()), Some(x));
        assert_eq!(Figures::parse(Figures::default().to_text().as_bytes()), Some(Figures::default()));
        for bad in ["", "1 2 3", "1 2 3 4 5 6 7 8", "a 2 3 4 5 6 7", "1 2 3 4 5 6 99999999999", "1  2 3 4 5 6 7"] {
            assert_eq!(Figures::parse(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn the_shared_address_only_reads_and_holds_two_at_once() {
        let mut g = Guard::new();
        let (r, _) = g.admit(&f(), 1, false, "DE", "POST", "a.test", 0, DAY);
        let r = r.unwrap_err();
        assert!(!r.limit && r.line.contains("only reads pages"));
        assert!(ok(g.admit(&f(), 1, false, "DE", "GET", "a.test", 0, DAY)));
        assert!(ok(g.admit(&f(), 1, false, "DE", "HEAD", "a.test", 0, DAY)));
        let (r, _) = g.admit(&f(), 1, false, "DE", "GET", "a.test", 0, DAY);
        assert!(r.unwrap_err().line.contains("already in flight"));
        // another account is not held up
        assert!(ok(g.admit(&f(), 2, false, "DE", "GET", "a.test", 0, DAY)));
        g.release(1, false);
        assert!(ok(g.admit(&f(), 1, false, "DE", "GET", "a.test", 0, DAY)));
    }

    #[test]
    fn the_daily_number_resets_on_a_new_day() {
        let mut g = Guard::new();
        for i in 0..5 {
            assert!(ok(g.admit(&f(), 1, false, "DE", "GET", "a.test", i, DAY)));
            g.release(1, false);
        }
        let (r, _) = g.admit(&f(), 1, false, "DE", "GET", "a.test", 9, DAY);
        assert!(r.unwrap_err().line.contains("5 requests through Uno's shared address today"));
        assert_eq!(g.pool_used(1, DAY), 5);
        assert!(ok(g.admit(&f(), 1, false, "DE", "GET", "a.test", 10, DAY + 1)));
    }

    #[test]
    fn many_sites_close_the_shared_address_for_a_while() {
        let mut g = Guard::new();
        for h in ["a.test", "b.test", "c.test"] {
            assert!(ok(g.admit(&f(), 1, false, "DE", "GET", h, 1000, DAY)));
            g.release(1, false);
        }
        let (r, ev) = g.admit(&f(), 1, false, "DE", "GET", "d.test", 2000, DAY);
        assert!(r.unwrap_err().line.contains("more than 3 different sites"));
        assert_eq!(ev.map(|e| e.kind), Some("fanout"));
        let (r, _) = g.admit(&f(), 1, false, "DE", "GET", "a.test", 3000, DAY);
        assert!(r.unwrap_err().line.contains("closed to this account for 60 more min"));
        // the block ends; the window forgot the old sites
        assert!(ok(g.admit(&f(), 1, false, "DE", "GET", "e.test", 2000 + 3_600_000, DAY)));
    }

    #[test]
    fn the_country_total_holds_for_all_accounts_and_alerts_once() {
        let mut g = Guard::new();
        let mut fig = f();
        fig.pool_day = 100;
        for a in 0..7 {
            assert!(ok(g.admit(&fig, a, false, "DE", "GET", "a.test", 0, DAY)));
        }
        let (r, ev) = g.admit(&fig, 50, false, "DE", "GET", "a.test", 0, DAY);
        assert!(r.unwrap_err().line.contains("at its limit for today (all accounts)"));
        assert_eq!(ev.map(|e| e.kind), Some("pool_total"));
        let (_, ev) = g.admit(&fig, 51, false, "DE", "GET", "a.test", 0, DAY);
        assert!(ev.is_none());
        // another country has its own total
        assert!(ok(g.admit(&fig, 50, false, "US", "GET", "a.test", 0, DAY)));
    }

    #[test]
    fn the_own_address_has_only_its_ceiling() {
        let mut g = Guard::new();
        for _ in 0..3 {
            assert!(ok(g.admit(&f(), 1, true, "DE", "POST", "a.test", 0, DAY)));
        }
        let (r, _) = g.admit(&f(), 1, true, "DE", "GET", "z.test", 0, DAY);
        assert!(r.unwrap_err().line.contains("through your address are already in flight"));
        g.release(1, true);
        assert!(ok(g.admit(&f(), 1, true, "DE", "DELETE", "q.test", 0, DAY)));
        assert_eq!(g.pool_used(1, DAY), 0);
    }

    #[test]
    fn hosts_of_urls() {
        assert_eq!(url_host("https://User:pw@Site.Test:8443/a?b#c"), "site.test");
        assert_eq!(url_host("http://site.test"), "site.test");
        assert_eq!(url_host("https://[2001:db8::1]:443/x"), "2001:db8::1");
        assert_eq!(url_host("https://a.test?x=1"), "a.test");
    }
}
