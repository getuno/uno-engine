// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! KV as a view of a space (M1_SPEC §15), checked from the gateway's side: the gateway's own KV
//! client (`spark_gw::kv_http::HttpKv`, what `SPARK_KV=service` runs in production) against the
//! real host N (`uno_foundation_serve::serve`) with its internal entry on, and the gateway's
//! behaviour suite for every KV (`spark_gw::kv_http::suite`) — the same one `MemKv`, spark-serve's
//! `SnapKv` and the mock KV service pass.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use spark_gw::backends::{Kv, KvQuota};
use spark_gw::console::http::ServiceToken;
use spark_gw::kv_http::{HttpKv, HttpKvConfig};
use uno_foundation_serve::{MemServed, Served, serve};
use uno_guardian::internal::InternalConfig;
use uno_guardian::kv::KvLimits;
use uno_guardian::{Config, Guardian, MemStore, Request};
use uno_jsrun::{JsOps, JsUpstream, Limits};

const TOKEN: &str = "fnd-service-0123456789abcdef0123456789-secret";
const Q: KvQuota = KvQuota { bytes: 4000, value_max: 100 };

struct Host {
    url: String,
    served: Arc<MemServed>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Host {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

fn host(kv: KvLimits) -> Host {
    let key = uno_guardian::biscuit_auth::KeyPair::new();
    let g = Guardian::new(
        MemStore::new(),
        Box::new(JsOps { limits: Limits::OP }) as Box<dyn uno_guardian::OpRunner + Send + Sync>,
        Box::new(JsUpstream { limits: Limits::RUN }) as Box<dyn uno_guardian::Upstream + Send + Sync>,
        uno_guardian::SystemClock,
        Config { root: key.public(), public_url: None },
    );
    let served = Arc::new(Served::new(g, Some(InternalConfig::new(TOKEN, kv, Some(key)).unwrap())));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (atx, arx) = std::sync::mpsc::channel();
    let s = served.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            atx.send(l.local_addr().unwrap()).unwrap();
            serve(l, s, async {
                let _ = rx.await;
            })
            .await;
        });
    });
    let addr = arx.recv_timeout(Duration::from_secs(10)).unwrap();
    Host { url: format!("http://{addr}"), served, stop: Some(tx) }
}

/// The limits the suite is written for: the service's own quota is the gateway's `q.bytes`, its
/// value maximum larger (the gateway's check refuses first).
fn suite_limits() -> KvLimits {
    KvLimits { bytes: Q.bytes, value_max: 1 << 20, namespaces: 10, local: false }
}

fn client(h: &Host) -> HttpKv {
    HttpKv::new(&h.url, ServiceToken::new(TOKEN).unwrap(), HttpKvConfig::default()).unwrap()
}

#[test]
fn the_gateways_kv_suite_passes_on_the_guardians_kv_view() {
    let h = host(suite_limits());
    let kv = client(&h);
    assert!(kv.probe().starts_with("answers"), "{}", kv.probe());
    spark_gw::kv_http::suite::run(&kv, 1, 2, &Q);
    let s = kv.stats();
    assert_eq!((s.down, s.refused_fast, s.breaker_open), (0, 0, false), "{s:?}");

    // Every write was a journal entry of the account's space, and the chain holds.
    let g = &h.served.g;
    for space in ["kv:1", "kv:2"] {
        let v = g.verify(space).unwrap();
        assert_eq!(v["ok"], json!(true), "{space}: {v}");
        assert!(v["entries"].as_u64().unwrap() > 1);
    }
}

#[test]
fn a_version_is_the_journal_position_of_the_write() {
    let h = host(suite_limits());
    let kv = client(&h);
    let v1 = kv.put(7, "default", "a", b"1", None, None, &Q).unwrap();
    let v2 = kv.put(7, "default", "b", b"2", None, None, &Q).unwrap();
    let head = h.served.g.settle("kv:7").unwrap().unwrap().0;
    assert_eq!(v2, head.pos, "the last write is the head");
    let e = h.served.g.entry("kv:7", v1).unwrap().unwrap();
    assert_eq!((e.op.as_str(), e.args["key"].as_str()), ("put", Some("a")));
    // A CAS is a `cas` entry; a refused one writes nothing.
    assert_eq!(kv.put(7, "default", "a", b"x", None, Some(v2), &Q), Err(spark_proto::ErrCode::Conflict));
    assert_eq!(h.served.g.settle("kv:7").unwrap().unwrap().0.pos, head.pos);
    let v3 = kv.put(7, "default", "a", b"3", None, Some(v1), &Q).unwrap();
    assert_eq!(h.served.g.entry("kv:7", v3).unwrap().unwrap().op, "cas");
    // Writes without a retry id leave no id records behind (the store does not grow by them).
    let store_keys: Vec<String> = uno_guardian::Store::list(&h.served.g.store, "s/kv:7/i/").unwrap();
    assert!(store_keys.is_empty(), "{store_keys:?}");
}

#[test]
fn the_internal_entry_takes_only_the_service_token() {
    let h = host(suite_limits());
    let wrong = HttpKv::new(&h.url, ServiceToken::new(&"w".repeat(40)).unwrap(), HttpKvConfig::default()).unwrap();
    assert_eq!(wrong.get(1, "default", "k").err(), Some(spark_proto::ErrCode::Unavailable));
    assert!(wrong.probe().contains("REFUSES THE TOKEN"), "{}", wrong.probe());
    // The public API does not reach the KV space without a ticket for it.
    let r = h.served.g.handle(&Request { method: "POST".into(), path: "/v1/spaces/kv:1/query".into(), body: br#"{"table":"kv"}"#.to_vec(), ..Default::default() });
    assert_eq!(r.status, 403, "{:?}", String::from_utf8_lossy(&r.body));
}

/// Numbers, not a check of speed: `cargo test --release -p uno-foundation-serve --test kv_view
/// -- --ignored --nocapture numbers`. Also: concurrent `incr` on one key loses nothing.
#[test]
#[ignore = "prints numbers; run in release"]
fn numbers_and_concurrent_counters() {
    let h = host(KvLimits { bytes: 1 << 30, value_max: 1 << 20, namespaces: 10, local: false });
    let kv = Arc::new(client(&h));
    let big = KvQuota { bytes: 1 << 30, value_max: 1 << 20 };
    kv.put(3, "default", "warm", b"x", None, None, &big).unwrap();
    let n = 2000;
    let t = std::time::Instant::now();
    for i in 0..n {
        kv.put(3, "default", &format!("k{i}"), b"0123456789abcdef0123456789abcdef", None, None, &big).unwrap();
    }
    let put_us = t.elapsed().as_micros() as f64 / n as f64;
    let t = std::time::Instant::now();
    for i in 0..n {
        kv.get(3, "default", &format!("k{i}")).unwrap().unwrap();
    }
    let get_us = t.elapsed().as_micros() as f64 / n as f64;
    // A list scans the table (the known gap: no ordered index yet).
    let t = std::time::Instant::now();
    let (page, _) = kv.list(3, "default", "k1", None, 100).unwrap();
    let list_ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(page.len(), 100);
    let (threads, per) = (8, 250);
    let t = std::time::Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let kv = kv.clone();
            let big = &big;
            s.spawn(move || {
                for _ in 0..per {
                    kv.incr(3, "default", "hits", 1, big).unwrap();
                }
            });
        }
    });
    let incr_ms = t.elapsed().as_millis();
    let (v, _) = kv.get(3, "default", "hits").unwrap().unwrap();
    assert_eq!(String::from_utf8(v).unwrap(), (threads * per).to_string(), "no increment lost");
    let t = std::time::Instant::now();
    let ok = h.served.g.verify("kv:3").unwrap();
    let verify_ms = t.elapsed().as_millis();
    assert_eq!(ok["ok"], json!(true));
    println!(
        "KV view over HTTP (HttpKv → host N, one process, loopback): put {put_us:.0} µs, get {get_us:.0} µs (sequential), list of 100 out of {n} keys {list_ms:.1} ms; {} incr from {threads} threads in {incr_ms} ms ({:.0}/s), none lost; verify of {} entries {verify_ms} ms",
        threads * per,
        (threads * per) as f64 * 1000.0 / incr_ms.max(1) as f64,
        ok["entries"]
    );
}
