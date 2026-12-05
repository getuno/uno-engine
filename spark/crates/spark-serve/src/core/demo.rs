// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The demo key of the landing pages: "Copy as curl" on the
//! Serverless function tab carries `Authorization: Bearer uno_demo` in place of a token the visitor
//! does not have yet, and the command they paste works.
//!
//! With this key the gateway runs exactly the page's example and nothing else: `POST /v1/run` with
//! three fields, `lang`, `code` and `exit_ip` — the code's sha256 of `<lang>\n<code>` (the
//! `x-spark-code-hash` of a run) one of `SPARK_DEMO_CODE_SHA256`, the country one of
//! `SPARK_DEMO_COUNTRIES`. The body that runs is made again from the checked fields, so what was
//! checked is what runs. It runs for real, as the Uno account `SPARK_DEMO_ACCOUNT`: a free service
//! account without computers, so its `fetch` goes out through Uno's shared address of the country
//! (GET/HEAD only, the Free daily reads), like the free step today. No visitor gets an account, no
//! real account's quota is spent.
//!
//! The answer is the function's own JSON, its fields in their order, one a line, and one more
//! field, `next`: that this was the demo and how to run your own code. Every refusal with the key
//! (another path, another code, a field more, a limit) carries the same `next`.
//!
//! Limits: per client address (`X-Forwarded-For` of the TLS proxy; IPv6 by /64) a minute
//! (`SPARK_DEMO_PER_IP_MIN`, 10, every request with the key counts) and a UTC day
//! (`SPARK_DEMO_PER_IP_DAY`, 100 runs); for everyone a UTC day (`SPARK_DEMO_DAY`, 240 runs — the
//! example reads two pages, so this stays under the Free 500 reads of the shared address and a
//! run never meets that limit half way); runs at once (`SPARK_DEMO_AT_ONCE`, 2 — the shared
//! address takes two requests of an account at once). Counters are in memory: a restart forgets
//! them, in the visitor's favour.

use super::{Answer, Core, Req, Resp};
use crate::access::TokenEntry;
use crate::config::DemoConfig;
use crate::limits::{PerMinute, Slots};
use crate::store::Lang;
use serde_json::{Value, json};
use spark_gw::plan::Plan;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The key the landings print. Public on purpose: it can do one thing.
pub const TOKEN: &str = "uno_demo";

/// Where a visitor gets an account (and so a key) of their own.
const SIGNUP: &str = "https://console.uno.place/?signup=1&lv=spark-demo";

/// How long a run waits for one of the `SPARK_DEMO_AT_ONCE` places.
const WAIT: Duration = Duration::from_secs(10);

pub struct Demo {
    cfg: DemoConfig,
    minute: PerMinute,
    day: Mutex<Day>,
    slots: Arc<Slots>,
}

/// Runs of one UTC day: all, and per client address (at most `SPARK_DEMO_DAY` entries).
#[derive(Default)]
struct Day {
    day: u64,
    total: u32,
    by_client: HashMap<u64, u32>,
}

fn utc_day() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() / 86_400).unwrap_or(0)
}

fn to_midnight() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    (86_400 - now % 86_400).max(1)
}

fn country_name(cc: &str) -> &str {
    match cc {
        "US" => "the US",
        "UK" | "GB" => "the UK",
        "DE" => "Germany",
        "FR" => "France",
        "IT" => "Italy",
        "PL" => "Poland",
        "ES" => "Spain",
        "JP" => "Japan",
        "NL" => "the Netherlands",
        _ => cc,
    }
}

/// The line every answer with the key ends with: how to run your own code.
pub fn next_line(country: Option<&str>) -> String {
    let from = country.map(|c| format!(" from {}", country_name(c))).unwrap_or_default();
    format!("Your own code: get a free key at {SIGNUP} or tell your agent 'Read console.uno.place/llms.txt and run my code on Uno Spark{from}'")
}

/// The client's address as the TLS proxy saw it (the last `X-Forwarded-For` entry: Caddy replaces
/// what an untrusted client sent, or appends to it), as a key: IPv4 itself, IPv6 its /64.
pub fn client(r: &Req) -> u64 {
    let ip = r.header("x-forwarded-for").and_then(|h| h.rsplit(',').next()).and_then(|s| s.trim().parse::<IpAddr>().ok());
    match ip {
        Some(IpAddr::V4(v)) => u32::from(v) as u64,
        Some(IpAddr::V6(v)) => match v.to_ipv4_mapped() {
            Some(v4) => u32::from(v4) as u64,
            None => (u128::from(v) >> 64) as u64,
        },
        None => 0,
    }
}

/// A JSON object with its fields in the order they came (duplicates kept): serde_json's own map
/// sorts them.
struct Ordered(Vec<(String, Value)>);

impl<'de> serde::Deserialize<'de> for Ordered {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Ordered, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Ordered;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Ordered, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = m.next_entry::<String, Value>()? {
                    out.push((k, v));
                }
                Ok(Ordered(out))
            }
        }
        d.deserialize_map(V)
    }
}

fn ordered_object(body: &[u8]) -> Option<Vec<(String, Value)>> {
    serde_json::from_slice::<Ordered>(body).ok().map(|o| o.0)
}

/// The answer as JSON with `next` after its own fields (in their order, one a line); an answer
/// that is not a JSON object becomes `{"answer": "<its text>", "next": …}`. Still valid JSON.
pub fn with_next(mut a: Answer, next: &str) -> Answer {
    if a.stream.is_some() {
        return a;
    }
    let fields = ordered_object(&a.resp.body).unwrap_or_else(|| {
        let text: String = String::from_utf8_lossy(&a.resp.body).trim().chars().take(4000).collect();
        vec![("answer".to_string(), Value::String(text))]
    });
    let mut out = String::from("{\n");
    for (k, v) in fields.iter().filter(|(k, _)| k != "next") {
        out.push_str(&format!("  {}: {v},\n", Value::String(k.clone())));
    }
    out.push_str(&format!("  \"next\": {}\n}}\n", Value::String(next.to_string())));
    a.resp.body = out.into_bytes();
    a.resp.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length"));
    a.resp.headers.push(("Content-Type".into(), "application/json".into()));
    a
}

/// A refusal with the key: `{"error", "message", "next"}`.
fn refuse(status: u16, code: &str, message: impl Into<String>, retry: Option<u64>) -> Answer {
    let mut r = Resp::error(status, code, message);
    if let Some(s) = retry {
        r.headers.push(("Retry-After".into(), s.to_string()));
    }
    with_next(r.into(), &next_line(None))
}

/// What the request may run: the checked fields.
struct Picked {
    lang: String,
    code: String,
    country: String,
}

impl Demo {
    pub fn new(cfg: DemoConfig) -> Demo {
        let slots = Slots::new(cfg.at_once.max(1));
        Demo { cfg, minute: PerMinute::default(), day: Mutex::new(Day::default()), slots }
    }

    /// For `/healthz` (counts only).
    pub fn stats(&self) -> Value {
        let d = self.day.lock().unwrap();
        let today = if d.day == utc_day() { d.total } else { 0 };
        json!({"runs_today": today, "day_limit": self.cfg.day_total})
    }

    /// The three fields of the page's example, or what is wrong, in a sentence.
    fn pick(&self, body: &[u8]) -> Result<Picked, String> {
        const AS_ON_PAGE: &str = "as the example on uno.place sends them";
        let fields = ordered_object(body).ok_or_else(|| format!("send JSON with lang, exit_ip and code, {AS_ON_PAGE}"))?;
        let (mut lang, mut code, mut cc) = (None, None, None);
        for (k, v) in fields {
            let slot = match k.as_str() {
                "lang" => &mut lang,
                "code" => &mut code,
                "exit_ip" => &mut cc,
                other => return Err(format!("the demo key takes only lang, exit_ip and code, {AS_ON_PAGE}; not {other:?}")),
            };
            if slot.is_some() {
                return Err(format!("{k} is in the request twice"));
            }
            let Value::String(s) = v else { return Err(format!("{k} is a string, {AS_ON_PAGE}")) };
            *slot = Some(s);
        }
        let (Some(lang), Some(code), Some(cc)) = (lang, code, cc) else {
            return Err(format!("the demo key needs all three of lang, exit_ip and code, {AS_ON_PAGE}"));
        };
        let countries = self.cfg.countries.join(", ");
        let country = match spark_gw::exit_ip::parse_country(&cc) {
            Ok(Some(c)) if self.cfg.countries.contains(&c) => c,
            _ => return Err(format!("exit_ip {cc:?}: the demo runs from one of {countries}")),
        };
        let not_it = "this is not the example from uno.place: the demo key runs only that code, unchanged";
        let l = match Lang::parse(&lang) {
            Some(l) if l.as_str() == lang => l,
            _ => return Err(not_it.into()),
        };
        let bytes = match l {
            Lang::Wasm => super::run::b64(&code).ok_or(not_it)?,
            Lang::Js | Lang::Python => code.as_bytes().to_vec(),
        };
        if !self.cfg.code_hashes.contains(&super::run::code_hash(l, &bytes)) {
            return Err(not_it.into());
        }
        Ok(Picked { lang, code, country })
    }

    /// Counts one run of the day, or says which day limit is used up.
    fn admit_day(&self, client: u64) -> Result<(), Answer> {
        let today = utc_day();
        let mut d = self.day.lock().unwrap();
        if d.day != today {
            *d = Day { day: today, ..Day::default() };
        }
        if d.total >= self.cfg.day_total {
            let msg = format!("the demo key has run {} times today, its limit for everyone; it opens again at 00:00 UTC", self.cfg.day_total);
            return Err(refuse(429, "demo_limit", msg, Some(to_midnight())));
        }
        let n = d.by_client.entry(client).or_insert(0);
        if *n >= self.cfg.per_ip_day {
            let msg = format!("the demo key runs {} times a day from one address; again at 00:00 UTC", self.cfg.per_ip_day);
            return Err(refuse(429, "demo_limit", msg, Some(to_midnight())));
        }
        *n += 1;
        d.total += 1;
        Ok(())
    }
}

impl Core {
    /// Every API request with the demo key (`api`, before any other token is looked at).
    pub(super) fn demo_api(&self, demo: &Demo, r: &Req, segs: &[&str]) -> Answer {
        let client = client(r);
        if let Err(wait) = demo.minute.take(client, demo.cfg.per_ip_min) {
            let msg = format!("the demo key takes {} requests a minute from one address; try again in {wait} s", demo.cfg.per_ip_min);
            return refuse(429, "demo_limit", msg, Some(wait));
        }
        if r.method != "POST" || segs != ["v1", "run"] {
            let msg = format!("uno_demo, the demo key from uno.place, runs only the page's example: POST /v1/run, not {} {}", r.method, r.path);
            return refuse(403, "demo_key", msg, None);
        }
        let access = self.access();
        if access.all_disabled || access.account_off(demo.cfg.account) {
            return refuse(503, "disabled", "the demo is switched off for now", Some(60));
        }
        let picked = match demo.pick(&r.body) {
            Ok(p) => p,
            Err(why) => return refuse(403, "demo_key", why, None),
        };
        if let Err(a) = demo.admit_day(client) {
            return a;
        }
        let Some(_slot) = demo.slots.take(WAIT) else {
            let msg = format!("the demo runs {} at once and all are busy; try again in a few seconds", demo.cfg.at_once);
            return refuse(503, "demo_busy", msg, Some(5));
        };
        let who = TokenEntry { account: demo.cfg.account, apps: 0, plan: Plan::Free, label: "demo".into() };
        let body = json!({"lang": &picked.lang, "code": &picked.code, "exit_ip": &picked.country});
        let req = Req { body: serde_json::to_vec(&body).unwrap_or_default(), ..r.clone() };
        let a = self.run(&who, &req);
        let status = a.resp.status;
        eprintln!("[spark-serve] demo run from {}: {status} ({})", picked.country, demo.stats());
        let next = if status == 200 {
            format!("That was the demo key: it runs only this example, through Uno's shared address. {}", next_line(Some(&picked.country)))
        } else {
            next_line(Some(&picked.country))
        };
        with_next(a, &next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_from(xff: &str) -> Req {
        Req {
            method: "POST".into(),
            host: "api.spark.test".into(),
            path: "/v1/run".into(),
            query: String::new(),
            scheme: "https".into(),
            headers: vec![("X-Forwarded-For".into(), xff.into())],
            body: Vec::new(),
        }
    }

    #[test]
    fn the_client_is_the_proxys_last_entry_and_ipv6_counts_by_64() {
        assert_eq!(client(&req_from("203.0.113.9")), u32::from(std::net::Ipv4Addr::new(203, 0, 113, 9)) as u64);
        assert_eq!(client(&req_from("1.2.3.4, 203.0.113.9")), client(&req_from("203.0.113.9")), "what the client wrote before the proxy's entry is not theirs to pick");
        assert_eq!(client(&req_from("2001:db8:1:2::1")), client(&req_from("2001:db8:1:2:ffff::7")));
        assert_ne!(client(&req_from("2001:db8:1:2::1")), client(&req_from("2001:db8:1:3::1")));
        assert_eq!(client(&req_from("::ffff:203.0.113.9")), client(&req_from("203.0.113.9")));
        assert_eq!(client(&req_from("not an address")), 0);
    }

    #[test]
    fn next_keeps_the_answers_own_order_and_stays_json() {
        let r = Resp { status: 200, headers: vec![("content-type".into(), "application/json".into()), ("content-length".into(), "9".into())], body: br#"{"title":"T","b":{"y":1,"x":2},"city":"C"}"#.to_vec() };
        let a = with_next(r.into(), "go on");
        let text = String::from_utf8(a.resp.body.clone()).unwrap();
        assert_eq!(text, "{\n  \"title\": \"T\",\n  \"b\": {\"x\":2,\"y\":1},\n  \"city\": \"C\",\n  \"next\": \"go on\"\n}\n");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["next"], "go on");
        assert_eq!(a.resp.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("content-type") || k.eq_ignore_ascii_case("content-length")).count(), 1, "{:?}", a.resp.headers);
        // Not an object: the text, as a string field.
        let a = with_next(Resp::text(502, "upstream \"failed\"\n".into()).into(), "go on");
        let v: Value = serde_json::from_slice(&a.resp.body).unwrap();
        assert_eq!((v["answer"].as_str(), v["next"].as_str(), a.resp.status), (Some("upstream \"failed\""), Some("go on"), 502));
        // A `next` of the function's own is replaced, not doubled.
        let a = with_next(Resp::json(200, json!({"next": "mine", "a": 1})).into(), "ours");
        let v: Value = serde_json::from_slice(&a.resp.body).unwrap();
        assert_eq!((v["next"].as_str(), v["a"].as_u64()), (Some("ours"), Some(1)));
        assert_eq!(String::from_utf8_lossy(&a.resp.body).matches("\"next\"").count(), 1);
    }

    #[test]
    fn the_next_line_names_the_country_and_where_to_go() {
        let l = next_line(Some("DE"));
        assert!(l.contains("from Germany'") && l.contains("console.uno.place/llms.txt") && l.contains(SIGNUP), "{l}");
        assert!(!next_line(None).contains(" from "));
    }
}
