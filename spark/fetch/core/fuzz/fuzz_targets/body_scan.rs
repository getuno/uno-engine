// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! A request body's placeholders found piece by piece (`secrets::BodyScan`: an upload's
//! body in parts) against the rule over the whole body (`Secrets::substitute`), for the body cut
//! anywhere into any number of pieces.
//!
//! Checked: no panic; the same refusal as the whole body's (`NotFound`, `Denied`), or the same
//! bytes and the same number of values put in; what is held back between two pieces is always
//! less than `PLACEHOLDER_MAX`; the count pass (the values' lengths) gives the length of the body
//! that goes out. The fuzz text: `@A@` .. `@F@` stand for placeholders (this call's of the
//! deploy's secrets, another nonce's, a reserved name, one not for the host, one the deploy does
//! not have, a name too long), `|` cuts a piece.
#![no_main]
use libfuzzer_sys::fuzz_target;
use spark_fetch_core::secrets::{nonce_hex, BodyScan, Seg, Secret, Secrets, PLACEHOLDER_MAX};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let host = ["s.test", "a.w.test", "w.test", "x.test."][(data[0] & 3) as usize];
    let data = &data[1..];
    let n = nonce_hex(&[0x5a; 16]);
    let other = nonce_hex(&[0x11; 16]);
    let mut s = Secrets::default();
    s.insert("SITE_KEY", Secret { value: b"k-SITE".to_vec(), hosts: vec!["s.test".into()], readable: false }).unwrap();
    s.insert("WILD", Secret { value: b"".to_vec(), hosts: vec!["*.w.test".into()], readable: false }).unwrap();
    s.insert("ANY_1", Secret { value: b"__UNO_SECRET_SITE_KEY_".to_vec(), hosts: vec!["s.test".into(), "*.w.test".into(), "x.test".into()], readable: true }).unwrap();
    s.insert("__UNO_AI", Secret { value: b"sk-ai".to_vec(), hosts: vec!["s.test".into()], readable: false }).unwrap();
    let long = "L".repeat(65);
    let names = ["SITE_KEY", "WILD", "ANY_1", "__UNO_AI", "NOPE", &long[..]];
    let mut body = Vec::new();
    let mut cuts = Vec::new();
    let mut k = 0;
    while k < data.len() {
        let b = data[k];
        k += 1;
        match b {
            b'|' => cuts.push(body.len()),
            b'@' if k + 1 < data.len() && data[k + 1] == b'@' => {
                let c = data[k];
                k += 2;
                let (name, nonce) = match c {
                    b'A'..=b'F' => (names[(c - b'A') as usize], &n),
                    b'a'..=b'f' => (names[(c - b'a') as usize], &other),
                    // a placeholder's start, cut off
                    b'0'..=b'9' => {
                        let p = Secrets::placeholder("SITE_KEY", &n);
                        body.extend_from_slice(&p.as_bytes()[..(c - b'0') as usize * p.len() / 10]);
                        continue;
                    }
                    _ => {
                        body.extend_from_slice(&[b'@', c, b'@']);
                        continue;
                    }
                };
                body.extend_from_slice(Secrets::placeholder(name, nonce).as_bytes());
            }
            _ => body.push(b),
        }
    }
    let whole = s.substitute(&body, host, &n);

    let mut scan = BodyScan::new(host, &n);
    let mut out = Vec::new();
    let mut count = 0usize;
    let mut used = 0usize;
    let mut fed = 0usize;
    let mut at = 0;
    let mut res = Ok(());
    cuts.push(body.len());
    let last_cut = cuts.len() - 1;
    for (j, &to) in cuts.iter().enumerate() {
        let to = to.max(at);
        let last = j == last_cut;
        res = scan.step(&s, &body[at..to], last, &mut |seg| match seg {
            Seg::Text(t) => {
                out.extend_from_slice(t);
                count += t.len();
                fed += t.len();
            }
            Seg::Secret(name, sec) => {
                out.extend_from_slice(&sec.value);
                count += sec.value.len();
                used += 1;
                fed += Secrets::placeholder(name, &n).len();
            }
        });
        at = to;
        if res.is_err() {
            break;
        }
        if !last {
            assert!(at - fed < PLACEHOLDER_MAX, "held back {} bytes", at - fed);
        } else {
            assert_eq!(fed, body.len(), "all of it out at the last piece");
        }
    }
    match (whole, res) {
        (Ok((w, nw)), Ok(())) => {
            assert!(out == w, "the same body: {:?} vs {:?}", String::from_utf8_lossy(&out), String::from_utf8_lossy(&w));
            assert_eq!(used, nw, "the same number of values");
            assert_eq!(count, w.len(), "the count pass's length is the body's");
        }
        (Err(a), Err(b)) => assert_eq!(a, b, "the same refusal"),
        (w, r) => panic!("whole {:?}, in pieces {:?} (body {:?}, cuts {cuts:?})", w.map(|x| x.1), r, String::from_utf8_lossy(&body)),
    }
});
