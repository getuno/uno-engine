// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The fetcher end to end over plain HTTP in a fake internet (tests/common): DNS, the SSRF guard,
//! the HTTP/1.1 client, redirects, limits.

mod common;
use common::*;
use spark_fetch_core::dns::DnsFail;
use spark_fetch_core::http::BadResp;
use spark_fetch_core::Why;
use spark_proto::ErrCode;
use std::rc::Rc;

const WEB: [u8; 4] = [93, 184, 216, 34];
const WEB2: [u8; 4] = [93, 184, 216, 35];

fn world() -> World {
    let mut w = World::new(cfg(vec![]));
    w.name("plain.test", WEB);
    w.name("other.test", WEB2);
    w
}

#[test]
fn a_get_with_content_length_and_what_the_server_sees() {
    let mut w = world();
    let log = w.serve(WEB, 80, None, fixed(&ok_body(b"hello")));
    let d = w.fetch("get", "http://plain.test/a/b?q=1#frag", &[("X-App", "1"), ("Host", "evil.test"), ("Connection", "keep-alive"), ("Transfer-Encoding", "chunked"), ("TE", "x")], b"");
    assert_eq!(d.why, Why::Ok);
    let (h, b) = d.result.unwrap();
    assert_eq!((h.status, &b[..]), (200, &b"hello"[..]));
    assert!(h.headers.contains(&("content-type".into(), "text/plain".into())), "{:?}", h.headers);
    let r = log.borrow()[0].clone();
    assert_eq!(r.line(), "GET /a/b?q=1 HTTP/1.1");
    assert_eq!(r.header("host").as_deref(), Some("plain.test"));
    assert_eq!(r.header("connection").as_deref(), Some("close"));
    assert_eq!(r.header("user-agent").as_deref(), Some("Uno-Spark/1"));
    assert_eq!(r.header("x-app").as_deref(), Some("1"));
    assert_eq!(r.header("transfer-encoding"), None);
    assert_eq!(r.header("te"), None);
    assert_eq!(r.head.matches("Host:").count() + r.head.matches("host:").count(), 1, "{}", r.head);
    assert_eq!(w.dns_queries(RESOLVER), vec!["plain.test".to_string()]);
}

#[test]
fn a_chunked_answer() {
    let mut w = world();
    w.serve(WEB, 80, None, fixed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n1;ext=1\r\n \r\n5\r\nworld\r\n0\r\nX-Trailer: 1\r\n\r\n"));
    let d = w.get("http://plain.test/");
    assert_eq!(body_text(&d), "hello world");
}

#[test]
fn an_answer_read_to_the_close() {
    let mut w = world();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let mut resp = b"HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
    resp.extend_from_slice(&big);
    w.serve(WEB, 80, None, fixed(&resp));
    let d = w.get("http://plain.test/big");
    assert_eq!(d.result.unwrap().1, big);
}

#[test]
fn a_post_with_a_body() {
    let mut w = world();
    let log = w.serve(WEB, 8080, None, Rc::new(|r: &SrvReq| Reply::Close(ok_body(format!("got {}", r.body.len()).as_bytes()))));
    let body: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let d = w.fetch("POST", "http://plain.test:8080/up", &[("Content-Type", "application/json"), ("Content-Length", "1")], &body);
    assert_eq!(body_text(&d), "got 200000");
    let r = log.borrow()[0].clone();
    assert_eq!(r.body, body);
    assert_eq!(r.header("content-length").as_deref(), Some("200000"));
    assert_eq!(r.header("host").as_deref(), Some("plain.test:8080"));
    // an empty POST still says its length
    let d = w.fetch("POST", "http://plain.test:8080/up", &[], b"");
    assert_eq!(body_text(&d), "got 0");
    assert_eq!(log.borrow()[1].header("content-length").as_deref(), Some("0"));
}

#[test]
fn a_head_answer_has_no_body() {
    let mut w = world();
    w.serve(WEB, 80, None, Rc::new(|_: &SrvReq| Reply::Open(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n".to_vec())));
    let d = w.fetch("HEAD", "http://plain.test/", &[], b"");
    let (h, b) = d.result.unwrap();
    assert_eq!((h.status, b.len()), (200, 0));
}

#[test]
fn names_cnames_and_the_cache() {
    let mut w = world();
    w.zone(RESOLVER, "www.alias.test", Zone::Cname("edge.cdn.test".into(), vec![WEB], 120));
    w.serve(WEB, 80, None, fixed(&ok_body(b"via cname")));
    assert_eq!(body_text(&w.get("http://www.alias.test/")), "via cname");
    assert_eq!(body_text(&w.get("http://WWW.Alias.Test./")), "via cname");
    assert_eq!(w.dns_queries(RESOLVER).len(), 1, "the second lookup is from the cache");
    assert!(w.f.dns_stats().cache_hits >= 1);
}

#[test]
fn nxdomain_servfail_and_a_silent_resolver() {
    let mut w = world();
    let d = w.get("http://nowhere.test/");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::NxDomain));
    w.zone(RESOLVER, "broken.test", Zone::ServFail);
    let d = w.get("http://broken.test/");
    assert_eq!(d.why, Why::Dns(DnsFail::Server));
    w.zone(RESOLVER, "slow.test", Zone::Silent);
    let t0 = w.t_ms;
    let d = w.get("http://slow.test/");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::Dns(DnsFail::Timeout)));
    let took = w.t_ms - t0;
    assert!((5_000..5_200).contains(&took), "DNS timeout after {took} ms");
    // retried once a second: 5 sends
    assert_eq!(w.dns_queries(RESOLVER).iter().filter(|n| *n == "slow.test").count(), 5);
    // the request's own deadline comes first when it is shorter
    w.start(7, "GET", "http://slow.test/x", &[], b"", 1_500).unwrap();
    let d = w.wait(7, 2_000);
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Timeout, Why::Timeout));
}

#[test]
fn the_second_resolver_answers_when_the_first_is_silent() {
    let mut c = cfg(vec![]);
    c.dns.servers = vec![[10, 0, 2, 99].into(), RESOLVER.into()];
    let mut w = World::new(c);
    w.name("plain.test", WEB);
    w.serve(WEB, 80, None, fixed(&ok_body(b"ok")));
    let t0 = w.t_ms;
    assert_eq!(body_text(&w.get("http://plain.test/")), "ok");
    assert!(w.t_ms - t0 >= 1_000 && w.t_ms - t0 < 1_500, "{} ms", w.t_ms - t0);
}

#[test]
fn forged_dns_answers_are_ignored() {
    let mut w = world();
    // an answer with another question than ours (a forged or stray packet): never taken
    let mut forged = vec![0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    forged.extend_from_slice(b"\x05other\x04test\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01");
    w.zone(RESOLVER, "forged.test", Zone::Raw(forged));
    let d = w.get("http://forged.test/");
    assert_eq!(d.why, Why::Dns(DnsFail::Timeout));
    assert!(w.f.dns_stats().ignored >= 1);
}

#[test]
fn a_name_on_a_private_address_is_denied() {
    let mut w = world();
    // DNS rebinding: a public name that answers with a private address
    for (name, ip) in [("rebind.test", [10, 0, 2, 2]), ("meta.test", [169, 254, 169, 254]), ("lo.test", [127, 0, 0, 1]), ("cgnat.test", [100, 64, 0, 9])] {
        w.serve(ip, 80, None, fixed(&ok_body(b"secret")));
        w.name(name, ip);
        let d = w.get(&format!("http://{name}/"));
        assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Denied, Why::Denied), "{name}");
    }
    for h in &w.hosts {
        for s in &h.servers {
            assert!(s.log.borrow().is_empty(), "no packet reached {:?}", h.ip);
        }
    }
    // a name with a private and a public address: only the public one is used
    w.zone(RESOLVER, "mixed.test", Zone::A(vec![[10, 0, 2, 2], WEB], 60));
    w.serve(WEB, 80, None, fixed(&ok_body(b"public")));
    assert_eq!(body_text(&w.get("http://mixed.test/")), "public");
}

#[test]
fn a_literal_private_address_or_a_bad_port_is_refused_at_once() {
    let mut w = world();
    for url in [
        "http://127.0.0.1/",
        "http://10.0.2.2:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::1]/",
        "http://0x7f.1/",
        "http://2130706433/",
        "http://plain.test:22/",
        "http://93.184.216.34:6379/",
        "ftp://plain.test/",
        "file:///etc/passwd",
    ] {
        assert_eq!(w.start(1, "GET", url, &[], b"", 5_000), Err(ErrCode::Denied), "{url}");
    }
    assert_eq!(w.start(1, "GET", "not a url", &[], b"", 5_000), Err(ErrCode::BadArg));
    assert_eq!(w.start(1, "BREW", "http://plain.test/", &[], b"", 5_000), Err(ErrCode::BadArg));
    assert_eq!(w.start(1, "GET", "http://plain.test/", &[("X-Bad", "a\r\nX-Injected: 1")], b"", 5_000), Err(ErrCode::BadArg));
    assert_eq!(w.start(1, "GET", "http://plain.test/", &[("Bad Name", "a")], b"", 5_000), Err(ErrCode::BadArg));
    assert_eq!(w.start(1, "GET", "http://plain.test/", &[], b"", 0), Err(ErrCode::Timeout));
    // a public IPv6 address: the node has no IPv6
    assert_eq!(w.start(1, "GET", "http://[2606:4700::1111]/", &[], b"", 5_000), Err(ErrCode::Unavailable));
    assert!(w.dropped == 0 && w.f.in_flight() == 0);
}

#[test]
fn a_redirect_is_followed_and_its_hop_guarded_again() {
    let mut w = world();
    let log1 = w.serve(WEB, 80, None, Rc::new(|r: &SrvReq| {
        Reply::Close(match r.line() {
            l if l.starts_with("GET /start") => b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n".to_vec(),
            l if l.starts_with("GET /next") => b"HTTP/1.1 301 Moved\r\nLocation: http://other.test/final\r\nContent-Length: 3\r\n\r\nabc".to_vec(),
            l if l.starts_with("POST /form") => b"HTTP/1.1 303 See Other\r\nLocation: http://other.test/done\r\n\r\n".to_vec(),
            l if l.starts_with("POST /keep") => b"HTTP/1.1 307 Temporary\r\nLocation: http://other.test/done\r\nContent-Length: 0\r\n\r\n".to_vec(),
            _ => ok_body(b"?"),
        })
    }));
    let log2 = w.serve(WEB2, 80, None, Rc::new(|r: &SrvReq| Reply::Close(ok_body(r.line().as_bytes()))));
    let d = w.fetch("GET", "http://plain.test/start", &[("Authorization", "Bearer s3cret"), ("Cookie", "a=b"), ("X-Keep", "1")], b"");
    assert_eq!(body_text(&d), "GET /final HTTP/1.1");
    assert_eq!(log1.borrow().len(), 2);
    let hop = log2.borrow()[0].clone();
    assert_eq!(hop.header("authorization"), None, "credentials never follow a redirect");
    assert_eq!(hop.header("cookie"), None);
    assert_eq!(hop.header("x-keep").as_deref(), Some("1"));
    assert_eq!(hop.header("host").as_deref(), Some("other.test"));
    // 303 after a POST: a GET without the body
    let d = w.fetch("POST", "http://plain.test/form", &[], b"name=x");
    assert_eq!(body_text(&d), "GET /done HTTP/1.1");
    assert!(log2.borrow()[1].body.is_empty());
    // 307 after a POST is the answer itself (ureq does not resend a body)
    let d = w.fetch("POST", "http://plain.test/keep", &[], b"x");
    assert_eq!(status(&d), 307);
    assert_eq!(w.f.stats.redirects, 3);
}

#[test]
fn a_redirect_to_a_refused_address_is_denied() {
    let mut w = world();
    w.name("rebind.test", [192, 168, 1, 1]);
    for to in ["http://127.0.0.1:80/healthz", "http://[::ffff:127.0.0.1]:80/", "http://169.254.169.254/latest/meta-data/", "https://[::ffff:10.0.0.1]/", "http://rebind.test/", "http://plain.test:25/"] {
        let loc = to.to_string();
        let mut w2 = world();
        w2.name("rebind.test", [192, 168, 1, 1]);
        w2.serve(WEB, 80, None, Rc::new(move |_: &SrvReq| Reply::Close(format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\n\r\n").into_bytes())));
        let d = w2.get("http://plain.test/");
        assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Denied, Why::Denied), "redirect to {to}");
    }
    // a redirect to another scheme is a failure, not a request
    w.serve(WEB, 80, None, fixed(b"HTTP/1.1 302 Found\r\nLocation: gopher://plain.test/\r\nContent-Length: 0\r\n\r\n"));
    let d = w.get("http://plain.test/");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::BadRedirect));
}

#[test]
fn too_many_redirects() {
    let mut w = world();
    let log = w.serve(WEB, 80, None, fixed(b"HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n"));
    let d = w.get("http://plain.test/loop");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::TooManyRedirects));
    // ureq's count, as the gateway has it: max_redirects 5 → 4 hops followed, the 5th answer fails
    assert_eq!(log.borrow().len(), 5);
    // no redirects for this call (the gateway: a request with a secret): the 302 is the answer
    let h = spark_proto::ReqHead { method: "GET".into(), url: "http://plain.test/x".into(), headers: vec![] };
    w.f.start_with(9, &h, b"", 5_000, &spark_fetch_core::Opts { no_redirects: true, ..Default::default() }).unwrap();
    assert_eq!(status(&w.wait(9, 6_000)), 302);
    // a 3xx without Location is an answer
    w.serve(WEB2, 80, None, fixed(b"HTTP/1.1 300 Choices\r\nContent-Length: 2\r\n\r\nab"));
    assert_eq!(body_text(&w.get("http://other.test/")), "ab");
}

#[test]
fn a_body_over_the_limit() {
    let mut w = world();
    let mut c = cfg(vec![]);
    c.max_body = 1000;
    let mut w2 = World::new(c);
    w2.name("plain.test", WEB);
    w2.serve(WEB, 80, None, Rc::new(|r: &SrvReq| {
        Reply::Close(match r.line() {
            l if l.contains("/cl") => ok_body(&[b'x'; 1001]),
            l if l.contains("/chunked") => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3e8\r\n".iter().copied().chain([b'y'; 1000]).chain(*b"\r\n1\r\nz\r\n0\r\n\r\n").collect(),
            l if l.contains("/close") => b"HTTP/1.0 200 OK\r\n\r\n".iter().copied().chain([b'z'; 5000]).collect(),
            _ => ok_body(&[b'k'; 1000]),
        })
    }));
    for p in ["/cl", "/chunked", "/close"] {
        let d = w2.get(&format!("http://plain.test{p}"));
        assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::TooLarge, Why::Http(BadResp::BodyTooLarge)), "{p}");
    }
    assert_eq!(w2.get("http://plain.test/exact").result.unwrap().1.len(), 1000);
    assert_eq!(w2.start(1, "POST", "http://plain.test/", &[], &[0; 1001], 5_000), Err(ErrCode::TooLarge));
    // the call's own limit
    w.serve(WEB, 80, None, fixed(&ok_body(&[1; 50])));
    let h = spark_proto::ReqHead { method: "GET".into(), url: "http://plain.test/".into(), headers: vec![] };
    w.f.start_with(3, &h, b"", 5_000, &spark_fetch_core::Opts { max_body: Some(10), ..Default::default() }).unwrap();
    assert_eq!(w.wait(3, 6_000).result.unwrap_err(), ErrCode::TooLarge);
}

#[test]
fn the_whole_request_has_one_deadline() {
    let mut w = world();
    w.serve(WEB, 80, None, Rc::new(|_: &SrvReq| Reply::Silent));
    let t0 = w.t_ms;
    w.start(1, "GET", "http://plain.test/", &[], b"", 3_000).unwrap();
    let d = w.wait(1, 4_000);
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Timeout, Why::Timeout));
    assert!((3_000..3_010).contains(&(w.t_ms - t0)), "{}", w.t_ms - t0);
    // a server that sends its body slower than the deadline: the same
    w.serve(WEB2, 80, None, Rc::new(|_: &SrvReq| Reply::Open(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc".to_vec())));
    w.start(2, "GET", "http://other.test/", &[], b"", 2_000).unwrap();
    assert_eq!(w.wait(2, 3_000).why, Why::Timeout);
    // the config's ceiling cuts a longer timeout of the call
    let mut c = cfg(vec![]);
    c.max_timeout_ms = 1_000;
    let mut w2 = World::new(c);
    w2.name("plain.test", WEB);
    w2.serve(WEB, 80, None, Rc::new(|_: &SrvReq| Reply::Silent));
    let t0 = w2.t_ms;
    w2.start(1, "GET", "http://plain.test/", &[], b"", 60_000).unwrap();
    assert_eq!(w2.wait(1, 2_000).why, Why::Timeout);
    assert!(w2.t_ms - t0 < 1_100);
}

#[test]
fn refused_and_unreachable_addresses_and_the_next_one() {
    let mut w = world();
    // a host with nothing on port 80: a reset
    w.host([93, 184, 216, 36]);
    w.name("closed.test", [93, 184, 216, 36]);
    let d = w.get("http://closed.test/");
    assert_eq!((d.result.unwrap_err(), d.why), (ErrCode::Unavailable, Why::ConnectRefused));
    // first address refuses, the second answers
    w.zone(RESOLVER, "two.test", Zone::A(vec![[93, 184, 216, 36], WEB], 60));
    w.serve(WEB, 80, None, fixed(&ok_body(b"second")));
    assert_eq!(body_text(&w.get("http://two.test/")), "second");
    // an address nobody answers: the connect timeout, then the next address
    let mut c = cfg(vec![]);
    c.connect_timeout_ms = 1_500;
    let mut w2 = World::new(c);
    w2.zone(RESOLVER, "hole.test", Zone::A(vec![[93, 184, 216, 99], WEB], 60));
    w2.serve(WEB, 80, None, fixed(&ok_body(b"after the hole")));
    let t0 = w2.t_ms;
    assert_eq!(body_text(&w2.get("http://hole.test/")), "after the hole");
    assert!(w2.t_ms - t0 >= 1_500 && w2.dropped > 0);
    w2.name("onlyhole.test", [93, 184, 216, 99]);
    assert_eq!(w2.get("http://onlyhole.test/").why, Why::ConnectTimeout);
}

#[test]
fn many_fetches_at_once_up_to_the_bound() {
    let mut c = cfg(vec![]);
    c.max_fetches = 16;
    let mut w = World::new(c);
    w.name("plain.test", WEB);
    w.serve(WEB, 80, None, Rc::new(|r: &SrvReq| Reply::Close(ok_body(r.line().as_bytes()))));
    for i in 0..16 {
        w.start(i, "GET", &format!("http://plain.test/{i}"), &[], b"", 10_000).unwrap();
    }
    // the next one is refused, not queued: the caller (the manager) answers the cell at once
    assert_eq!(w.start(99, "GET", "http://plain.test/x", &[], b"", 10_000), Err(ErrCode::Limit));
    assert_eq!(w.f.in_flight(), 16);
    for i in 0..16 {
        let d = w.wait(i, 10_000);
        assert_eq!(body_text(&d), format!("GET /{i} HTTP/1.1"));
    }
    assert_eq!(w.dns_queries(RESOLVER).len(), 1, "one query for sixteen requests to one name");
    w.start(100, "GET", "http://plain.test/again", &[], b"", 10_000).unwrap();
    assert_eq!(status(&w.wait(100, 10_000)), 200);
    // sockets and ports are given back
    for _ in 0..3000 {
        w.step();
    }
    assert_eq!(w.f.stats.closing, 0);
}

#[test]
fn a_cancelled_request_ends_quietly() {
    let mut w = world();
    w.serve(WEB, 80, None, Rc::new(|_: &SrvReq| Reply::Silent));
    w.start(5, "GET", "http://plain.test/", &[], b"", 10_000).unwrap();
    for _ in 0..50 {
        w.step();
    }
    assert!(w.f.cancel(5));
    assert!(!w.f.cancel(5));
    for _ in 0..50 {
        w.step();
    }
    assert!(w.done.is_empty() && w.f.in_flight() == 0);
}

#[test]
fn the_mark_of_the_spark() {
    let mut w = world();
    let log = w.serve(WEB, 80, None, fixed(&ok_body(b"")));
    let h = spark_proto::ReqHead { method: "GET".into(), url: "http://u:p@plain.test/".into(), headers: vec![] };
    w.f.start_with(1, &h, b"", 5_000, &spark_fetch_core::Opts { mark: Some("my-app; free".into()), ..Default::default() }).unwrap();
    w.wait(1, 6_000).result.unwrap();
    let r = log.borrow()[0].clone();
    assert_eq!(r.header("x-uno-spark").as_deref(), Some("my-app; free"));
    assert_eq!(r.header("authorization").as_deref(), Some("Basic dTpw"));
}

#[test]
fn the_memory_budget_of_all_requests() {
    let mut c = cfg(vec![]);
    c.mem_budget = 1 << 20;
    let mut w = World::new(c);
    w.name("plain.test", WEB);
    w.serve(WEB, 80, None, Rc::new(|r: &SrvReq| Reply::Close(if r.line().contains("/big") { ok_body(&vec![7; 700_000]) } else { ok_body(b"small") })));
    // a request body that does not fit is refused at start
    assert_eq!(w.start(1, "POST", "http://plain.test/", &[], &vec![0; (1 << 20) + 1], 5_000), Err(ErrCode::Limit));
    // two big answers at once do not fit: one of them fails, the other comes whole
    w.start(2, "GET", "http://plain.test/big", &[], b"", 10_000).unwrap();
    w.start(3, "GET", "http://plain.test/big", &[], b"", 10_000).unwrap();
    let (a, b) = (w.wait(2, 10_000), w.wait(3, 10_000));
    let mut whys = vec![a.why.clone(), b.why.clone()];
    whys.sort_by_key(|w| format!("{w:?}"));
    assert_eq!(whys, vec![Why::Memory, Why::Ok]);
    assert!(a.result.as_ref().map(|r| r.1.len() == 700_000).unwrap_or(true) && [a.result.as_ref().err(), b.result.as_ref().err()].contains(&Some(&ErrCode::Limit)));
    assert_eq!(w.f.held(), 0);
    assert_eq!(body_text(&w.get("http://plain.test/small")), "small");
    // what the PD still holds of answers taken counts too: with it, a body that fit no longer does
    w.f.outside = (1 << 20) - 1000;
    assert_eq!(w.start(4, "POST", "http://plain.test/", &[], &vec![0; 2000], 5_000), Err(ErrCode::Limit));
    w.f.outside = 0;
    w.start(5, "POST", "http://plain.test/", &[], &vec![0; 2000], 5_000).unwrap();
    w.wait(5, 6_000).result.unwrap();
}

#[test]
fn the_poll_delay_says_when_to_come_back() {
    let mut w = world();
    w.step();
    assert_eq!(w.f.poll_delay_ms(), None, "nothing in flight");
    w.serve(WEB, 80, None, Rc::new(|_: &SrvReq| Reply::Silent));
    w.start(1, "GET", "http://plain.test/", &[], b"", 3_000).unwrap();
    for _ in 0..100 {
        w.step();
    }
    let d = w.f.poll_delay_ms().unwrap();
    assert!(d <= 2_900, "{d}");
}

/// TESTS ONLY `Guard::dev_shift` (an emulator stand on a host without root, scripts/stand/README.md row 123):
/// the stand's resolver and server listen at port + shift; the URL names the usual port, the guard checks
/// the pair as named, the server sees the same request (Host without a port); other ports stay refused.
#[test]
fn a_test_stand_on_shifted_ports() {
    const STAND: [u8; 4] = [10, 0, 2, 2];
    let mut c = cfg(vec![]);
    c.dns.servers = vec![STAND.into()];
    c.dns.port = 40053;
    c.guard.dev_allow = vec![(STAND.into(), 80)];
    c.guard.dev_shift = 40000;
    let mut w = World::new(c);
    w.resolver_on(STAND, 40053);
    w.zone(STAND, "s.fetch.test", Zone::A(vec![STAND], 300));
    let log = w.serve(STAND, 40080, None, fixed(&ok_body(b"stand")));
    let d = w.get("http://s.fetch.test/x");
    assert_eq!(d.why, Why::Ok, "{d:?}");
    assert_eq!(body_text(&d), "stand");
    assert_eq!(log.borrow().len(), 1);
    assert_eq!(log.borrow()[0].header("host").as_deref(), Some("s.fetch.test"));
    assert_eq!(w.dns_queries(STAND), vec!["s.fetch.test".to_string()]);
    let d = w.get("http://s.fetch.test:8080/x");
    assert_ne!(d.why, Why::Ok, "not a dev pair: a private address, refused");
    assert_eq!(log.borrow().len(), 1);
}
