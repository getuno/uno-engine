// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The timers of the node's apps (`env.TIMERS`, GAPS D4, docs/TIMERS_NODE.md): the node keeps and
//! fires them itself, by its own clock, with the rules of `uno-timers` — the same as `spark-serve`
//! on the VPS. Here: the book and what the manager needs around it (the plans it heard, which apps'
//! records were read this session, the reserved origin's URL, the request a timer makes). The
//! record of each app is the guardian's (`/internal/timers-rec`, `lib.rs`): written before an answer
//! goes to whoever set it and before a timer's call goes out, read back when the app is deployed.
//! What the loop itself reads and writes (an app's record after its deploy, a timer's attempt and
//! its end) is sent without waiting for the answer (`Timers::later`): the loop goes on, the call by
//! a timer goes out once its attempt is written.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spark_proto::{HostCall, ReqHead};
use uno_timers::due::Sleeping;
use uno_timers::later::Later;
use uno_timers::{Book, Due, Limits};

use crate::push_json;

/// The reserved origin the SDKs call (`spark_gw::timers::HOST`).
pub(crate) const HOST: &str = "timers.uno.invalid";
/// Timers fired in one round of the loop, at most (one per app, the plan's gap between them).
pub(crate) const PER_TICK: usize = 4;
/// The manager's reads and writes of records the guardian has not answered yet, at most: no new
/// call is begun past it (each begins with a write); and reads sent in one round, at most.
pub(crate) const LATER_MAX: usize = 64;
/// `env.TIMERS` changes (set, delete) one call of a cell may make: each waits for the guardian's
/// journal (0.4–1 s under load), so a call in a loop would hold the node (review 11.11). Past it, 429.
pub(crate) const CHANGES_MAX: u32 = 16;
pub(crate) const LOADS_PER_TICK: usize = 8;

#[derive(Default)]
pub(crate) struct Stats {
    /// `env.TIMERS` calls of cells, and of the gateway (`TimersApi`)
    pub bindings: u64,
    pub api: u64,
    pub imported: u64,
    pub fired: u64,
    /// fired calls whose answer was a refusal or failure of the moment (tried again)
    pub retried: u64,
    /// records read from / written to the guardian, and what failed of it
    pub loaded: u64,
    pub stored: u64,
    pub store_errors: u64,
    /// the gateway's asks for apps to load before their timers (`uno_timers::due`), and the
    /// records of apps it has no more, deleted
    pub due_asks: u64,
    pub dropped: u64,
}

/// The heap the timers book of all apps may take (`uno_timers::cost`), of the manager's 32 MiB
/// (`gen_system.py`): past it a set is 507 (docs/TIMERS_NODE.md, "The book's memory"). Records read back
/// are always taken, so the book can be over it by what was stored before a restart.
pub(crate) const BOOK_MAX: usize = 8 << 20;

pub(crate) struct Timers {
    pub book: Book,
    pub limits: Limits,
    /// Account → Free (`EdgePlan`); an account the gateway has not named is Free.
    plans: BTreeMap<u64, bool>,
    /// Apps whose record was read from the guardian this session (or that had none there), with
    /// the account it was read for: a name that is another account's now is read again for it
    /// (review 11.11).
    loaded: BTreeMap<String, u64>,
    /// Deployed apps whose record may not be read yet: set by a deploy, cleared by the round that
    /// finds none (`Manager::timers_tick`) — the loop does not look through every route each turn.
    pub unloaded: bool,
    /// The host of the entry's requests without the app's label (`shop.spark.example` →
    /// `spark.example`), for the URL of a timer's request; learned from the entry.
    pub domain: Option<String>,
    /// Next round, in counter ticks; and when apps not yet read are tried again.
    pub next_tick: u64,
    pub next_load: u64,
    /// Numbers the manager's own calls (records, timers' calls) under `TIMERS_ID_BIT`.
    pub seq: u64,
    /// Reads and writes of records sent to the guardian, their answers to come (`uno_timers::later`).
    pub later: Later,
    /// Records of apps not deployed here, for the gateway to load them before their timers
    /// (`uno_timers::due`): listed from the guardian once a session, kept up as apps come and go.
    pub sleeping: Sleeping,
    /// The list is whole this session; else where its next page starts.
    pub listed: bool,
    pub list_after: Option<String>,
    pub st: Stats,
}

impl Timers {
    pub(crate) fn new() -> Timers {
        Timers {
            book: Book::with_bounds(spark_proto::TIMERS_REC_MAX, BOOK_MAX),
            limits: Limits::PRODUCT,
            plans: BTreeMap::new(),
            loaded: BTreeMap::new(),
            unloaded: false,
            domain: None,
            next_tick: 0,
            next_load: 0,
            seq: 0,
            later: Later::default(),
            sleeping: Sleeping::default(),
            listed: false,
            list_after: None,
            st: Stats::default(),
        }
    }

    /// A new session: deploys are numbered anew and come again, each with its record.
    pub(crate) fn session(&mut self) {
        self.book = Book::with_bounds(spark_proto::TIMERS_REC_MAX, BOOK_MAX);
        self.plans.clear();
        self.loaded.clear();
        self.unloaded = false;
        self.later.clear();
        self.sleeping.clear();
        self.listed = false;
        self.list_after = None;
    }

    pub(crate) fn set_plan(&mut self, account: u64, free: bool) {
        self.plans.insert(account, free);
    }

    pub(crate) fn free(&self, account: u64) -> bool {
        self.plans.get(&account).copied().unwrap_or(true)
    }

    /// `app`'s record was read this session for `account`.
    pub(crate) fn is_loaded(&self, account: u64, app: &str) -> bool {
        self.loaded.get(app) == Some(&account)
    }

    /// The app's record as the guardian had it (`None`: it had none).
    pub(crate) fn loaded_from(&mut self, account: u64, app: &str, rec: Option<&[u8]>) {
        self.st.loaded += 1;
        self.later.overtake(app);
        self.sleeping.remove(account, app);
        self.loaded.insert(app.to_string(), account);
        self.book.drop_app(app);
        if let Some(b) = rec {
            if self.book.load_app(app, b).is_err() {
                crate::log(&alloc::format!("cellmgr: timers: the record of {app} does not read; it is left as it is and not used\n"));
            }
        }
    }

    /// The app's memory is not its record any more (a write that failed): read again before use.
    pub(crate) fn forget(&mut self, app: &str) {
        self.book.drop_app(app);
        self.loaded.remove(app);
        self.unloaded = true;
        self.later.overtake(app);
    }

    pub(crate) fn next_id(&mut self) -> u64 {
        self.seq = (self.seq + 1) & ((1 << 40) - 1);
        crate::TIMERS_ID_BIT | self.seq
    }

    pub(crate) fn take_due(&mut self, now_ms: u64) -> Vec<Due> {
        let plans = &self.plans;
        self.book.take_due(&self.limits, now_ms, PER_TICK, |a| plans.get(&a).copied().unwrap_or(true))
    }

    /// Learns the entry's domain from one of its requests for `app`: `https://<app>.<domain>/…`.
    pub(crate) fn learn_domain(&mut self, app: &[u8], url: &str) {
        if self.domain.is_some() {
            return;
        }
        let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) else { return };
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        let Some(d) = host.strip_prefix(core::str::from_utf8(app).unwrap_or("\u{0}")).and_then(|r| r.strip_prefix('.')) else { return };
        if !d.is_empty() && d.len() <= 253 && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            self.domain = Some(d.to_ascii_lowercase());
        }
    }
}

/// The path (and query) of a request to the reserved origin `host` (`timers.uno.invalid`,
/// `machines.uno.invalid`), if `url` is one: `http`/`https`, that host
/// exactly (any case), no port, no user (`spark_gw::uno_machines::origin_path`).
pub(crate) fn origin_path(url: &str, host: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if !rest[..end].eq_ignore_ascii_case(host) {
        return None;
    }
    let tail = rest[end..].split('#').next().unwrap_or("");
    Some(match tail.strip_prefix('?') {
        Some(_) => alloc::format!("/{tail}"),
        None if tail.is_empty() => "/".to_string(),
        None => tail.to_string(),
    })
}

/// A cell's outgoing request to [`HOST`]: its method, path and body.
pub(crate) fn binding_call(hc: &HostCall) -> Option<(String, String, &[u8])> {
    binding_call_to(hc, HOST)
}

/// A cell's outgoing request to the reserved origin `host` (`env.TIMERS`, `env.UNO`): its method,
/// path and body.
pub(crate) fn binding_call_to<'a>(hc: &'a HostCall, host: &str) -> Option<(String, String, &'a [u8])> {
    let (method, url, body) = match hc {
        HostCall::Fetch { head, body } => {
            // read without building it: a cell's head of a megabyte (`crate::json`)
            let h = crate::json::fetch_head(head)?;
            (h.method.flatten().unwrap_or_else(|| "GET".into()), h.url??, body.as_slice())
        }
        HostCall::HttpFetch { head, body, .. } | HostCall::FetchStart { head, body, .. } => (head.method.clone(), head.url.clone(), body.as_slice()),
        _ => return None,
    };
    let path = origin_path(&url, host)?;
    Some((method.to_ascii_uppercase(), path, body))
}

/// The request of a timer's call, in the head the deploy's kind reads (a component: postcard
/// `ReqHead`; a core module: JSON `{"headers","method","url"}`, as the entry makes them), with the
/// headers `spark-serve` sends: which timer, the moment it was for, the attempt.
pub(crate) fn request_head(d: &Due, domain: Option<&str>, component: bool) -> Vec<u8> {
    let host = alloc::format!("{}.{}", d.app, domain.unwrap_or("node.invalid"));
    let url = alloc::format!("https://{host}{}", d.timer.path);
    let mut headers: Vec<(String, String)> = alloc::vec![
        ("host".into(), host),
        (uno_timers::H_TIMER.into(), d.timer.id.clone()),
        (uno_timers::H_TIMER_AT.into(), d.timer.for_ms.to_string()),
        (uno_timers::H_ATTEMPT.into(), d.timer.attempts.to_string()),
        ("user-agent".into(), "uno-spark-timer".into()),
    ];
    if !d.timer.body.is_empty() {
        let json = d.timer.body.starts_with('{') || d.timer.body.starts_with('[');
        headers.push(("content-type".into(), if json { "application/json" } else { "text/plain; charset=utf-8" }.into()));
    }
    if component {
        return spark_proto::head_to_bytes(&ReqHead { method: d.timer.method.clone(), url, headers });
    }
    let mut o = String::with_capacity(128 + url.len());
    o.push_str("{\"headers\":[");
    for (i, (k, v)) in headers.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        o.push_str("[\"");
        push_json(&mut o, k);
        o.push_str("\",\"");
        push_json(&mut o, v);
        o.push_str("\"]");
    }
    o.push_str("],\"method\":\"");
    push_json(&mut o, &d.timer.method);
    o.push_str("\",\"url\":\"");
    push_json(&mut o, &url);
    o.push_str("\"}");
    o.into_bytes()
}

/// The status a timer's call ended with, as `spark-serve` would answer it: the app's own when it
/// answered; 503 when nothing ran (no cell, no grant: tried again); 500 when it failed.
pub(crate) fn status_of(outcome: spark_proto::Outcome, app_status: u16) -> u16 {
    use spark_proto::Outcome;
    match outcome {
        Outcome::Ok => app_status,
        Outcome::Unavailable => 503,
        Outcome::WallLimit => 504,
        _ => 500,
    }
}

/// The answer to a change of an app's timers the node's store did not take
/// (`Manager::timers_store`), nothing changed: the node's data at its ceiling (`Limit`, the
/// guardian's `507 storage_full`) is 429 `limit`, as `env.KV` answers it — trying again does not
/// help until data is deleted (run 103: 503 «try again» had the app retry forever); a record too
/// large for the node, 413; the store away or its copy behind, 503 with `unavailable` — a retry.
pub(crate) fn store_refused(e: spark_proto::ErrCode, unavailable: &str) -> (u16, Vec<u8>) {
    match e {
        spark_proto::ErrCode::Limit => error_json(429, "limit", "the node's storage is full: nothing was changed; delete data (KV keys, timers) to make room"),
        spark_proto::ErrCode::TooLarge => error_json(413, "too_large", "the app's timers are too large a record for the node; nothing was changed"),
        _ => error_json(503, "unavailable", unavailable),
    }
}

/// An error answer in `uno-timers`' shape.
pub(crate) fn error_json(status: u16, error: &str, message: &str) -> (u16, Vec<u8>) {
    let code = match error {
        "not_found" => "not-found",
        "unavailable" => "unavailable",
        "limit" => "limit",
        "too_large" => "too-large",
        "off" => "denied",
        _ => "bad-arg",
    };
    (status, serde_json::json!({"error": error, "code": code, "message": message}).to_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use spark_proto::ErrCode;

    /// Run 103: a change of an app's timers on a node whose data is at its ceiling is a limit (429
    /// `limit`, as env.KV's), not 503 «try again»; the store away or a copy behind stays 503.
    #[test]
    fn a_full_node_refuses_timers_as_a_limit_and_a_moment_as_unavailable() {
        let body = |r: (u16, Vec<u8>)| (r.0, serde_json::from_slice::<serde_json::Value>(&r.1).unwrap());
        let (st, v) = body(store_refused(ErrCode::Limit, "try again"));
        assert_eq!((st, v["error"].as_str(), v["code"].as_str()), (429, Some("limit"), Some("limit")), "{v}");
        let msg = v["message"].as_str().unwrap();
        assert!(msg.contains("storage is full") && msg.contains("nothing was changed") && !msg.contains("try again"), "{msg}");
        for e in [ErrCode::Unavailable, ErrCode::Timeout, ErrCode::Internal] {
            let (st, v) = body(store_refused(e, "the node's store did not take it; nothing was changed, try again"));
            assert_eq!((st, v["code"].as_str()), (503, Some("unavailable")), "{e:?}: {v}");
        }
        assert_eq!(body(store_refused(ErrCode::TooLarge, "x")).0, 413);
    }
}
