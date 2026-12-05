// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The app's request with its secrets' placeholders (`secrets::prepare`): a secret's value ends up
//! in the request only when it goes to that secret's host; an exit route never does; no panic.
//! `@P@` in the fuzz text is this call's placeholder of SITE_KEY (host s.test), `@Q@` of the exit
//! route `__UNO_EXIT_DE`, `@R@` of WILD (hosts *.w.test).
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_fetch_core::secrets::{nonce_hex, prepare, Secret, Secrets};
use spark_proto::ReqHead;

const KEY: &str = "k-SITE-9f2b";
const EXIT: &str = "10.1.2.3:8080 Basic ZXhpdDpzM2NyM3Q=";
const WILD: &str = "w-WILD-77aa";

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if text.contains(KEY) || text.contains(EXIT) || text.contains("ZXhpdDpzM2NyM3Q") || text.contains(WILD) {
        return; // the app may write any text itself
    }
    let n = nonce_hex(&[0x5a; 16]);
    let mut s = Secrets::default();
    s.insert("SITE_KEY", Secret { value: KEY.into(), hosts: vec!["s.test".into()], readable: false }).unwrap();
    s.insert("__UNO_EXIT_DE", Secret { value: EXIT.into(), hosts: vec!["*".into()], readable: true }).unwrap();
    s.insert("WILD", Secret { value: WILD.into(), hosts: vec!["*.w.test".into()], readable: false }).unwrap();
    let fill = |t: &str| t.replace("@P@", &Secrets::placeholder("SITE_KEY", &n)).replace("@Q@", &Secrets::placeholder("__UNO_EXIT_DE", &n)).replace("@R@", &Secrets::placeholder("WILD", &n));
    // url \x1f header name \x1f header value \x1f body
    let mut parts = text.splitn(4, '\u{1f}');
    let url = fill(parts.next().unwrap_or(""));
    let hn = fill(parts.next().unwrap_or("x-a"));
    let hv = fill(parts.next().unwrap_or(""));
    let body = fill(parts.next().unwrap_or(""));
    let h = ReqHead { method: "POST".into(), url, headers: vec![(hn, hv)] };
    let Ok(p) = prepare(&s, &n, &h, body.as_bytes(), 1 << 16) else { return };
    // the fields apart (\x1f never is in one): text the app split across two fields is not a value
    let mut all = p.head.url.clone().into_bytes();
    for (k, v) in &p.head.headers {
        all.push(0x1f);
        all.extend_from_slice(k.as_bytes());
        all.push(0x1f);
        all.extend_from_slice(v.as_bytes());
    }
    all.push(0x1f);
    all.extend_from_slice(&p.body);
    let has = |v: &str| all.windows(v.len()).any(|w| w == v.as_bytes());
    let host = url_host(&p.head.url);
    assert!(!has(EXIT) && !has("ZXhpdDpzM2NyM3Q"), "an exit route in an app's request to {host}");
    if has(KEY) {
        assert_eq!(host, "s.test", "SITE_KEY to {host}");
    }
    if has(WILD) {
        assert!(host.ends_with(".w.test") && host.len() > ".w.test".len(), "WILD to {host}");
    }
});

/// The host the fetcher will go to: the same WHATWG parser as `prepare` and the fetcher.
fn url_host(u: &str) -> String {
    // one root dot (`s.test.`) is the same host (review 11.11)
    url::Url::parse(u).ok().and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase())).map(|h| h.strip_suffix('.').map(String::from).unwrap_or(h)).unwrap_or_default()
}
