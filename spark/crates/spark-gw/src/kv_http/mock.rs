// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! TESTS ONLY: the KV service as [`super::wire`] reads the contract, as a small HTTP server on
//! 127.0.0.1 — what `HttpKv` is tested against, in this crate and in spark-serve.
//!
//! The semantics recorded for the real service, which differ from the
//! old `MemKv`: versions come from one sequence (never given twice, not even after a delete), and
//! `incr` keeps the key's TTL. Also as recorded: a namespace is created explicitly; quota bytes
//! count key + value + 64 per key; 429 over a limit. Where nothing is recorded this mock picks
//! one reading (each is an **[assumed]** point of `wire.rs`): `if_version=0` = «only if absent»,
//! 413 for a value over the maximum, a non-number under `incr` → 400 `KV_NOT_A_NUMBER`, `expires_at`
//! as RFC 3339, an opaque list cursor, `DELETE` of a missing key → 204.
//!
//! It also misbehaves on request ([`Fault`]).

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Bytes a key costs in the quota on top of its key and value (recorded by the packaging thread).
pub const ENTRY_OVERHEAD: u64 = 64;

#[derive(Clone, Debug)]
pub enum Fault {
    /// Answer after this long (the client's deadline should fire first).
    Hang(Duration),
    /// This status with `{"error": code}` (an empty code: no body).
    Status(u16, &'static str),
    /// 307 to another path of this server, which counts a hit if followed.
    Redirect,
    /// A 200 with a body far over any cap.
    Oversize,
    /// A 200 whose body is not JSON.
    NotJson,
    /// Close the connection without an answer.
    Drop,
}

pub struct Entry {
    pub value: Vec<u8>,
    pub version: u64,
    pub expires_at: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub raw_path: String,
    pub account: Option<String>,
    pub authorization: Option<String>,
}

pub struct MockState {
    /// Accounts in the `KV_SERVICE` flag; `None` = all.
    pub enabled: Option<HashSet<u64>>,
    pub quota_bytes: u64,
    pub value_max: usize,
    pub ns_max: usize,
    /// Requests per second per account; `None` = no limit.
    pub rps: Option<u32>,
    pub namespaces: BTreeSet<(u64, String)>,
    pub map: BTreeMap<(u64, String, String), Entry>,
    pub used: HashMap<u64, u64>,
    pub seq: u64,
    /// Added to the wall clock (seconds): expire keys without waiting.
    pub clock_skew: u64,
    pub fault: Option<(Fault, Option<u32>)>,
    pub seen: Vec<Seen>,
    rate: HashMap<(u64, u64), u32>,
}

impl Default for MockState {
    fn default() -> Self {
        MockState {
            enabled: None,
            quota_bytes: 100 << 20,
            value_max: 64 << 10,
            ns_max: 10,
            rps: None,
            namespaces: BTreeSet::new(),
            map: BTreeMap::new(),
            used: HashMap::new(),
            seq: 0,
            clock_skew: 0,
            fault: None,
            seen: Vec::new(),
            rate: HashMap::new(),
        }
    }
}

struct Inner {
    token: String,
    st: Mutex<MockState>,
    stop: AtomicBool,
    addr: SocketAddr,
}

pub struct MockKvService {
    inner: Arc<Inner>,
    pub addr: SocketAddr,
}

impl Drop for MockKvService {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
    }
}

impl MockKvService {
    pub fn start(token: &str) -> MockKvService {
        let l = TcpListener::bind("127.0.0.1:0").expect("mock KV service: bind 127.0.0.1:0");
        let addr = l.local_addr().unwrap();
        let inner = Arc::new(Inner { token: token.to_string(), st: Mutex::new(MockState::default()), stop: AtomicBool::new(false), addr });
        let i = inner.clone();
        std::thread::Builder::new()
            .name("mock-kv".into())
            .spawn(move || {
                for s in l.incoming() {
                    if i.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(s) = s else { continue };
                    let i = i.clone();
                    std::thread::spawn(move || serve(&i, s));
                }
            })
            .expect("mock KV thread");
        MockKvService { inner, addr }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut MockState) -> T) -> T {
        f(&mut self.inner.st.lock().unwrap())
    }

    /// `n`: for that many requests (`None` = until cleared).
    pub fn fault(&self, f: Fault, n: Option<u32>) {
        self.with(|st| st.fault = Some((f, n)));
    }

    pub fn clear_fault(&self) {
        self.with(|st| st.fault = None);
    }

    pub fn hits(&self) -> usize {
        self.with(|st| st.seen.len())
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.with(|st| st.seen.clone())
    }

    /// The stored value of a key, if live.
    pub fn value(&self, account: u64, ns: &str, key: &str) -> Option<Vec<u8>> {
        let now = now_s();
        self.with(|st| st.map.get(&(account, ns.to_string(), key.to_string())).filter(|e| live(e, now + st.clock_skew)).map(|e| e.value.clone()))
    }
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn live(e: &Entry, now: u64) -> bool {
    e.expires_at.is_none_or(|t| t > now)
}

fn reply(s: &mut TcpStream, status: u16, ctype: &str, extra: &str, body: &[u8]) {
    let head = format!("HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
    let _ = s.flush();
}

fn reply_json(s: &mut TcpStream, status: u16, v: &Value) {
    reply(s, status, "application/json", "", v.to_string().as_bytes());
}

fn err(s: &mut TcpStream, status: u16, code: &str) {
    reply_json(s, status, &json!({ "error": code, "message": "mock" }));
}

fn unhex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(unhex(*b.get(i + 1)?)? << 4 | unhex(*b.get(i + 2)?)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn query(q: &str) -> Option<HashMap<String, String>> {
    let mut m = HashMap::new();
    for kv in q.split('&').filter(|x| !x.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        m.insert(pct_decode(k)?, pct_decode(v)?);
    }
    Some(m)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn rfc3339(t: u64) -> String {
    let d = crate::console::time::day_string(crate::console::time::day_of(t));
    let s = t % 86_400;
    format!("{d}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

fn valid_ns(ns: &str) -> bool {
    !ns.is_empty() && ns.len() <= 64 && ns.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn serve(inner: &Arc<Inner>, mut s: TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(clone) = s.try_clone() else { return };
    let mut r = BufReader::new(clone);
    let mut line = String::new();
    if r.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let (mut len, mut auth, mut account) = (0usize, None::<String>, None::<String>);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            let v = v.trim().to_string();
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.parse().unwrap_or(0),
                "authorization" => auth = Some(v),
                "x-uno-account" => account = Some(v),
                _ => {}
            }
        }
    }
    let mut body = vec![0u8; len.min(8 << 20)];
    if r.read_exact(&mut body).is_err() {
        return;
    }
    let fault = {
        let mut st = inner.st.lock().unwrap();
        st.seen.push(Seen { method: method.clone(), raw_path: target.clone(), account: account.clone(), authorization: auth.clone() });
        match &mut st.fault {
            Some((f, n)) => {
                let f = f.clone();
                match n {
                    Some(0) => {
                        st.fault = None;
                        None
                    }
                    Some(k) => {
                        *k -= 1;
                        Some(f)
                    }
                    None => Some(f),
                }
            }
            None => None,
        }
    };
    match fault {
        Some(Fault::Hang(d)) => {
            std::thread::sleep(d);
            return reply_json(&mut s, 200, &json!({}));
        }
        Some(Fault::Status(st, code)) if code.is_empty() => return reply(&mut s, st, "text/plain", "", b""),
        Some(Fault::Status(st, code)) => return err(&mut s, st, code),
        Some(Fault::Redirect) => return reply(&mut s, 307, "text/plain", &format!("Location: http://{}/followed\r\n", inner.addr), b""),
        Some(Fault::Oversize) => return reply(&mut s, 200, "application/json", "", &vec![b' '; 5 << 20]),
        Some(Fault::NotJson) => return reply(&mut s, 200, "text/html", "", b"<html>proxy</html>"),
        Some(Fault::Drop) => return,
        None => {}
    }
    if auth.as_deref() != Some(&format!("Bearer {}", inner.token)) {
        return err(&mut s, 401, "UNAUTHORIZED");
    }
    let (path, q) = target.split_once('?').unwrap_or((&target, ""));
    let Some(rest) = path.strip_prefix(super::wire::PREFIX) else {
        // Go's ServeMux: a plain-text 404 without a code.
        return reply(&mut s, 404, "text/plain", "", b"404 page not found");
    };
    let Some(acc) = account.as_deref().and_then(|a| a.parse::<u64>().ok()).filter(|&a| a > 0) else {
        return err(&mut s, 400, "KV_BAD_ACCOUNT");
    };
    let Some(q) = query(q) else { return err(&mut s, 400, "KV_BAD_QUERY") };
    let segs: Option<Vec<String>> = rest.split('/').skip(1).map(pct_decode).collect();
    let Some(segs) = segs else { return err(&mut s, 400, "KV_BAD_PATH") };
    let mut st = inner.st.lock().unwrap();
    let st = &mut *st;
    if st.enabled.as_ref().is_some_and(|e| !e.contains(&acc)) {
        return err(&mut s, 403, "KV_NOT_ENABLED");
    }
    let now = now_s() + st.clock_skew;
    if let Some(rps) = st.rps {
        let n = st.rate.entry((acc, now)).or_default();
        *n += 1;
        if *n > rps {
            return err(&mut s, 429, "KV_RATE_LIMITED");
        }
    }
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    match (method.as_str(), segs.as_slice()) {
        ("POST", []) => {
            let Some(name) = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string)) else {
                return err(&mut s, 400, "KV_BAD_BODY");
            };
            if !valid_ns(&name) {
                return err(&mut s, 400, "KV_BAD_NAMESPACE");
            }
            if st.namespaces.contains(&(acc, name.clone())) {
                return reply_json(&mut s, 200, &json!({"name": name, "created": false}));
            }
            if st.namespaces.iter().filter(|(a, _)| *a == acc).count() >= st.ns_max {
                return err(&mut s, 429, "KV_NAMESPACE_LIMIT");
            }
            st.namespaces.insert((acc, name.clone()));
            reply_json(&mut s, 201, &json!({"name": name, "created": true}))
        }
        (_, [ns, ..]) if !st.namespaces.contains(&(acc, ns.to_string())) => err(&mut s, 404, "KV_NAMESPACE_NOT_FOUND"),
        ("GET", [ns]) => {
            let prefix = q.get("prefix").cloned().unwrap_or_default();
            let limit = q.get("limit").and_then(|l| l.parse::<usize>().ok()).unwrap_or(100).clamp(1, 1000);
            let after = match q.get("cursor") {
                None => None,
                Some(c) => match c.strip_prefix("c1.").and_then(|h| (0..h.len()).step_by(2).map(|i| h.get(i..i + 2).and_then(|x| u8::from_str_radix(x, 16).ok())).collect::<Option<Vec<u8>>>()).and_then(|b| String::from_utf8(b).ok()) {
                    Some(k) => Some(k),
                    None => return err(&mut s, 400, "KV_BAD_CURSOR"),
                },
            };
            let mut keys = Vec::new();
            let mut cursor = Value::Null;
            let start = after.clone().unwrap_or_else(|| prefix.clone());
            for ((a, n, k), e) in st.map.range((acc, ns.to_string(), start)..) {
                if *a != acc || n != ns || !k.starts_with(&prefix) {
                    break;
                }
                if after.as_ref().is_some_and(|c| k <= c) || !live(e, now) {
                    continue;
                }
                if keys.len() == limit {
                    cursor = json!(format!("c1.{}", hex(keys.last().and_then(|x: &Value| x["key"].as_str()).unwrap_or("").as_bytes())));
                    break;
                }
                keys.push(json!({"key": k, "version": e.version, "expires_at": e.expires_at.map(rfc3339), "size": e.value.len()}));
            }
            reply_json(&mut s, 200, &json!({"keys": keys, "cursor": cursor}))
        }
        ("GET", [ns, key]) => match st.map.get(&(acc, ns.to_string(), key.to_string())).filter(|e| live(e, now)) {
            Some(e) => reply(&mut s, 200, "application/octet-stream", &format!("X-Kv-Version: {}\r\n", e.version), &e.value),
            None => err(&mut s, 404, "KV_KEY_NOT_FOUND"),
        },
        ("DELETE", [ns, key]) => {
            if let Some(e) = st.map.remove(&(acc, ns.to_string(), key.to_string())) {
                *st.used.entry(acc).or_default() -= key.len() as u64 + e.value.len() as u64 + ENTRY_OVERHEAD;
            }
            reply(&mut s, 204, "text/plain", "", b"")
        }
        ("PUT", [ns, key]) => {
            let ttl = match q.get("ttl").map(|t| t.parse::<u64>()) {
                None => None,
                Some(Ok(t)) if t >= 60 => Some(t),
                Some(_) => return err(&mut s, 400, "KV_BAD_TTL"),
            };
            let if_version = match q.get("if_version").map(|t| t.parse::<u64>()) {
                None => None,
                Some(Ok(v)) => Some(v),
                Some(_) => return err(&mut s, 400, "KV_BAD_VERSION"),
            };
            match write(st, acc, ns, key, body, ttl.map(|t| now + t), if_version, now) {
                Ok(v) => reply_json(&mut s, 200, &json!({"version": v})),
                Err((status, code)) => err(&mut s, status, code),
            }
        }
        ("POST", [ns, key, "incr"]) => {
            let Some(delta) = serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("delta").and_then(Value::as_i64)) else {
                return err(&mut s, 400, "KV_BAD_BODY");
            };
            let k = (acc, ns.to_string(), key.to_string());
            let (cur, exp) = match st.map.get(&k).filter(|e| live(e, now)) {
                Some(e) => match std::str::from_utf8(&e.value).ok().and_then(|t| t.trim().parse::<i64>().ok()) {
                    Some(n) => (n, e.expires_at),
                    None => return err(&mut s, 400, "KV_NOT_A_NUMBER"),
                },
                None => (0, None),
            };
            let Some(new) = cur.checked_add(delta) else { return err(&mut s, 400, "KV_OVERFLOW") };
            match write(st, acc, ns, key, new.to_string().into_bytes(), exp, None, now) {
                Ok(v) => reply_json(&mut s, 200, &json!({"value": new, "version": v})),
                Err((status, code)) => err(&mut s, status, code),
            }
        }
        _ => reply(&mut s, 404, "text/plain", "", b"404 page not found"),
    }
}

#[allow(clippy::too_many_arguments)]
fn write(st: &mut MockState, acc: u64, ns: &str, key: &str, value: Vec<u8>, expires_at: Option<u64>, if_version: Option<u64>, now: u64) -> Result<u64, (u16, &'static str)> {
    if key.is_empty() || key.len() > 512 {
        return Err((400, "KV_BAD_KEY"));
    }
    if value.len() > st.value_max {
        return Err((413, "KV_VALUE_TOO_LARGE"));
    }
    let k = (acc, ns.to_string(), key.to_string());
    let old = st.map.get(&k);
    let cur = old.filter(|e| live(e, now)).map(|e| e.version).unwrap_or(0);
    if if_version.is_some_and(|v| v != cur) {
        return Err((409, "KV_VERSION_CONFLICT"));
    }
    let cost = |v: &[u8]| key.len() as u64 + v.len() as u64 + ENTRY_OVERHEAD;
    let old_bytes = old.map(|e| cost(&e.value)).unwrap_or(0);
    let used = st.used.get(&acc).copied().unwrap_or(0) - old_bytes + cost(&value);
    if used > st.quota_bytes {
        return Err((429, "KV_QUOTA_EXCEEDED"));
    }
    st.used.insert(acc, used);
    st.seq += 1;
    let version = st.seq;
    st.map.insert(k, Entry { value, version, expires_at });
    Ok(version)
}
