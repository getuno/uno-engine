// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
use super::mock::{Fault, MockKvService};
use super::*;
use crate::backends::MemKv;
use std::time::Instant;

const TOKEN: &str = "kvtok-0123456789abcdef0123456789-secret-tail";
const Q: KvQuota = KvQuota { bytes: 4000, value_max: 100 };

fn service() -> MockKvService {
    let m = MockKvService::start(TOKEN);
    m.with(|st| {
        st.quota_bytes = Q.bytes;
        st.value_max = 1 << 20; // the gateway's own check (q.value_max) must refuse first
    });
    m
}

fn client(m: &MockKvService, cfg: HttpKvConfig) -> HttpKv {
    HttpKv::new(&m.url(), ServiceToken::new(TOKEN).unwrap(), cfg).unwrap()
}

fn quick() -> HttpKvConfig {
    HttpKvConfig { connect: Duration::from_millis(300), request: Duration::from_millis(400), breaker_after: 3, breaker_open: Duration::from_millis(600) }
}

#[test]
fn the_same_suite_passes_on_memkv_and_on_the_service() {
    super::suite::run(&MemKv::default(), 1, 2, &Q);
    super::suite::run_batch(&MemKv::default(), 3, &Q);
    let m = service();
    let kv = client(&m, HttpKvConfig::default());
    super::suite::run(&kv, 1, 2, &Q);
    let s = kv.stats();
    assert_eq!((s.down, s.refused_fast, s.breaker_open), (0, 0, false), "{s:?}");
}

#[test]
fn requests_carry_the_token_the_account_and_one_segment_per_key() {
    let m = service();
    let kv = client(&m, HttpKvConfig::default());
    kv.put(7, "default", "users/1?x#y%z", b"\x00\xff", Some(60), Some(0), &Q).unwrap();
    let seen = m.seen();
    // The namespace did not exist: put → 404 → create → put again.
    let shape: Vec<(&str, &str)> = seen.iter().map(|s| (s.method.as_str(), s.raw_path.as_str())).collect();
    assert_eq!(
        shape,
        [
            ("PUT", "/internal/kv/default/users%2F1%3Fx%23y%25z?ttl=60&if_version=0"),
            ("POST", "/internal/kv"),
            ("PUT", "/internal/kv/default/users%2F1%3Fx%23y%25z?ttl=60&if_version=0"),
        ]
    );
    for s in &seen {
        assert_eq!(s.authorization.as_deref(), Some(format!("Bearer {TOKEN}").as_str()));
        assert_eq!(s.account.as_deref(), Some("7"));
    }
    assert_eq!(m.value(7, "default", "users/1?x#y%z").as_deref(), Some(&b"\x00\xff"[..]));
    // The namespace is made once.
    kv.put(7, "default", "k2", b"x", None, None, &Q).unwrap();
    kv.incr(7, "default", "n", 1, &Q).unwrap();
    assert_eq!(m.seen().iter().filter(|s| s.method == "POST" && s.raw_path == "/internal/kv").count(), 1);
}

#[test]
fn definite_answers_become_the_apps_codes() {
    let m = service();
    let kv = client(&m, HttpKvConfig::default());
    kv.put(1, "default", "k", b"x", None, None, &Q).unwrap();

    m.with(|st| st.enabled = Some([2].into()));
    assert_eq!(kv.get(1, "default", "k").err(), Some(ErrCode::Denied), "account outside the KV_SERVICE flag");
    assert_eq!(kv.put(1, "default", "k", b"x", None, None, &Q).err(), Some(ErrCode::Denied));
    m.with(|st| st.enabled = None);

    m.with(|st| st.rps = Some(1));
    std::thread::sleep(Duration::from_millis(1100));
    let r: Vec<_> = (0..3).map(|_| kv.get(1, "default", "k").err()).collect();
    assert!(r.contains(&Some(ErrCode::Limit)), "429 over the rate: {r:?}");
    m.with(|st| st.rps = None);

    m.with(|st| st.value_max = 10);
    assert_eq!(kv.put(1, "default", "k", &[0; 11], None, None, &Q).err(), Some(ErrCode::TooLarge), "the service's 413 (its tariff can be smaller)");
    m.with(|st| st.value_max = 1 << 20);

    m.with(|st| st.ns_max = 1);
    assert_eq!(kv.put(1, "second", "k", b"x", None, None, &Q).err(), Some(ErrCode::Limit), "namespaces over the tariff");

    for (status, code, want) in [(409, "KV_VERSION_CONFLICT", ErrCode::Conflict), (422, "KV_SOMETHING", ErrCode::BadArg), (403, "KV_READ_ONLY", ErrCode::Denied), (402, "", ErrCode::Limit)] {
        m.fault(Fault::Status(status, code), Some(1));
        assert_eq!(kv.put(1, "default", "k", b"x", None, None, &Q).err(), Some(want), "{status} {code}");
    }
    assert_eq!(kv.stats().down, 0, "definite answers are not «down»");
    assert!(!kv.stats().breaker_open);

    // Refused here, before any request: the account the service cannot know.
    let before = m.hits();
    assert_eq!(kv.get(0, "default", "k").err(), Some(ErrCode::Denied));
    assert_eq!(kv.get(1 << 40, "default", "k").err(), Some(ErrCode::Denied));
    assert_eq!(kv.put(1, "default", "k", &[0; 101], None, None, &Q).err(), Some(ErrCode::TooLarge));
    assert_eq!(m.hits(), before);
}

#[test]
fn a_service_that_misbehaves_is_unavailable_never_not_found() {
    let m = service();
    let kv = client(&m, HttpKvConfig { breaker_after: 1000, ..quick() });
    kv.put(1, "default", "k", b"x", None, None, &Q).unwrap();
    let faults = [
        Fault::Status(500, ""),
        Fault::Status(502, ""),
        Fault::Status(503, "KV_UNAVAILABLE"),
        // A route that is not there (the internal entry is off) is not a missing key.
        Fault::Status(404, ""),
        Fault::Status(401, "UNAUTHORIZED"),
        Fault::Status(403, "FORBIDDEN"),
        Fault::Redirect,
        Fault::Oversize,
        Fault::Drop,
    ];
    for f in faults {
        m.fault(f.clone(), Some(1));
        assert_eq!(kv.get(1, "default", "k").err(), Some(ErrCode::Unavailable), "get under {f:?}");
        m.fault(f.clone(), Some(1));
        assert_eq!(kv.delete(1, "default", "k").err(), Some(ErrCode::Unavailable), "delete under {f:?}");
    }
    assert!(m.seen().iter().all(|s| s.raw_path != "/followed"), "a redirect is not followed (it would carry the token)");
    m.fault(Fault::NotJson, Some(1));
    assert_eq!(kv.put(1, "default", "k", b"x", None, None, &Q).err(), Some(ErrCode::Unavailable), "a 200 that is not the contract");
    m.fault(Fault::NotJson, Some(1));
    assert_eq!(kv.list(1, "default", "", None, 10).err(), Some(ErrCode::Unavailable));
    m.fault(Fault::NotJson, Some(1));
    assert_eq!(kv.incr(1, "default", "n", 1, &Q).err(), Some(ErrCode::Unavailable));
    assert_eq!(kv.get(1, "default", "k").unwrap().map(|x| x.0), Some(b"x".to_vec()), "and back to normal");

    // A wrong token: the service says 401 → UNAVAILABLE for the app, the reason for the operator.
    let wrong = HttpKv::new(&m.url(), ServiceToken::new(&"w".repeat(40)).unwrap(), quick()).unwrap();
    assert_eq!(wrong.get(1, "default", "k").err(), Some(ErrCode::Unavailable));
    assert!(wrong.stats().last_problem.contains("401"), "{:?}", wrong.stats());
    assert!(wrong.probe().contains("REFUSES THE TOKEN"), "{}", wrong.probe());
    assert!(kv.probe().starts_with("answers"), "{}", kv.probe());
}

#[test]
fn a_hanging_service_costs_the_deadline_then_the_breaker_refuses_at_once() {
    let m = service();
    let kv = client(&m, quick());
    kv.put(1, "default", "k", b"x", None, None, &Q).unwrap();
    m.fault(Fault::Hang(Duration::from_secs(5)), None);
    for i in 0..3 {
        let t = Instant::now();
        assert_eq!(kv.get(1, "default", "k").err(), Some(ErrCode::Unavailable));
        let ms = t.elapsed().as_millis();
        assert!((300..1500).contains(&ms), "call {i}: the deadline is 400 ms, took {ms} ms");
    }
    // Three in a row: the breaker is open; calls fail at once and do not reach the service.
    let hits = m.hits();
    let t = Instant::now();
    for _ in 0..100 {
        assert_eq!(kv.get(1, "default", "k").err(), Some(ErrCode::Unavailable));
    }
    assert!(t.elapsed() < Duration::from_millis(100), "100 refusals took {:?}", t.elapsed());
    assert_eq!(m.hits(), hits);
    let s = kv.stats();
    assert!(s.breaker_open && s.refused_fast == 100 && s.down == 3, "{s:?}");
    assert!(!format!("{s:?}").contains("secret-tail"));
    // The service is back; after the pause the next call goes through and closes the breaker.
    m.clear_fault();
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(kv.get(1, "default", "k").unwrap().map(|x| x.0), Some(b"x".to_vec()));
    assert!(!kv.stats().breaker_open);
}

#[test]
fn nobody_listening_fails_fast() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let kv = HttpKv::new(&format!("http://127.0.0.1:{port}"), ServiceToken::new(TOKEN).unwrap(), quick()).unwrap();
    let t = Instant::now();
    assert_eq!(kv.get(1, "default", "k").err(), Some(ErrCode::Unavailable));
    assert!(t.elapsed() < Duration::from_millis(500));
    assert!(kv.probe().starts_with("DOES NOT ANSWER"));
    let p = kv.stats().last_problem;
    assert!(!p.contains("127.0.0.1") && !p.contains("/internal/kv"), "the URL (it holds the key) is not in the reason: {p}");
}

#[test]
fn https_only_and_the_token_never_printed() {
    let t = ServiceToken::new(TOKEN).unwrap();
    assert!(HttpKv::new("http://kv.example.com", t.clone(), HttpKvConfig::default()).unwrap_err().contains("https"));
    assert!(HttpKv::new("https://kv.example.com/?a=1", t.clone(), HttpKvConfig::default()).is_err());
    assert!(HttpKv::new("https://user:pw@kv.example.com", t.clone(), HttpKvConfig::default()).is_err());
    let kv = HttpKv::new("https://kv.example.com/", t, HttpKvConfig::default()).unwrap();
    assert_eq!(kv.base(), "https://kv.example.com");
    assert!(!format!("{kv:?}").contains("secret-tail"));
}

#[test]
fn the_token_file_is_for_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("spark-kv-token-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("kv.token");
    std::fs::write(&p, format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let e = token_from_file(&p).unwrap_err();
    assert!(e.contains("0600") && !e.contains("secret-tail"), "{e}");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(token_from_file(&p).is_ok(), "a trailing newline is fine");
    std::fs::write(&p, "short").unwrap();
    assert!(token_from_file(&p).is_err());
    assert!(token_from_file(&d.join("missing")).is_err());
    let _ = std::fs::remove_dir_all(&d);
}
