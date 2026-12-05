// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean exit IP (`Opts::via`): requests through an exit address's proxy in the fake
//! internet — https as a CONNECT tunnel with TLS to the site inside it, plain http in absolute
//! form; the proxy's credentials go to the proxy only; the site's name is checked here as on the
//! direct path; a refused tunnel, a proxy that is not there, a private proxy.

mod common;
use common::*;
use spark_fetch_core::{Opts, Via, Why};
use spark_proto::ErrCode;
use std::net::Ipv4Addr;
use std::rc::Rc;

/// The site's address (nothing listens there: everything goes through the proxy).
const SITE: [u8; 4] = [104, 16, 0, 9];
const PROXY: [u8; 4] = [185, 10, 0, 7];
const PORT: u16 = 11000;
/// `user:pass`
const BASIC: &str = "Basic dXNlcjpwYXNz";

fn via(basic: &str) -> Opts {
    Opts { via: Some(Via { addr: Ipv4Addr::from(PROXY), port: PORT, basic: basic.into() }), mark: Some("app; free".into()), ..Opts::default() }
}

fn echo() -> Handler {
    Rc::new(|r: &SrvReq| {
        let auth = r.header("proxy-authorization").unwrap_or_default();
        let mark = r.header("x-uno-spark").unwrap_or_default();
        Reply::Close(ok_body(format!("{} | auth={auth} | mark={mark}", r.line()).as_bytes()))
    })
}

fn world() -> (World, Ca) {
    let ca = Ca::p256("Exit Test Root");
    let mut w = World::new(cfg(vec![ca.der.clone()]));
    w.name("site.test", SITE);
    w.name("inner.test", [10, 1, 2, 3]);
    (w, ca)
}

fn run(w: &mut World, method: &str, url: &str, opts: &Opts) -> spark_fetch_core::Done {
    let id = 7000 + w.t_ms;
    w.start_with(id, method, url, &[], b"", 10_000, opts).unwrap();
    w.wait(id, 12_000)
}

#[test]
fn https_goes_through_a_connect_tunnel_with_tls_to_the_site() {
    let (mut w, ca) = world();
    let (site, _) = server_config(ca.server(&["site.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let (log, connects) = w.proxy(PROXY, PORT, Some(BASIC), site, echo());
    let d = run(&mut w, "GET", "https://site.test/a?b=1", &via(BASIC));
    assert_eq!(d.why, Why::Ok, "{d:?}");
    // the site sees an ordinary request: no proxy credentials, no mark of ours
    assert_eq!(body_text(&d), "GET /a?b=1 HTTP/1.1 | auth= | mark=");
    let c = connects.borrow();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].line(), "CONNECT site.test:443 HTTP/1.1");
    assert_eq!(c[0].header("proxy-authorization").as_deref(), Some(BASIC));
    assert_eq!(c[0].header("host").as_deref(), Some("site.test:443"));
    assert_eq!(log.borrow()[0].header("host").as_deref(), Some("site.test"));
    assert_eq!(w.f.stats.tunnels, 1);
    // the name was looked up here for the guard, as on the direct path
    assert!(w.dns_queries(RESOLVER).iter().any(|q| q == "site.test"));
}

#[test]
fn plain_http_goes_in_absolute_form_with_the_proxy_credentials() {
    let (mut w, ca) = world();
    let (site, _) = server_config(ca.server(&["site.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let (log, connects) = w.proxy(PROXY, PORT, Some(BASIC), site, echo());
    let d = run(&mut w, "GET", "http://site.test:8080/p?q=2", &via(BASIC));
    assert_eq!(d.why, Why::Ok, "{d:?}");
    assert_eq!(body_text(&d), format!("GET http://site.test:8080/p?q=2 HTTP/1.1 | auth={BASIC} | mark="));
    assert!(connects.borrow().is_empty());
    assert_eq!(log.borrow()[0].header("host").as_deref(), Some("site.test:8080"));
    assert_eq!(w.f.stats.tunnels, 0);
}

#[test]
fn a_tunnel_the_proxy_refuses_is_unavailable_and_reaches_no_site() {
    let (mut w, ca) = world();
    let (site, _) = server_config(ca.server(&["site.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let (log, connects) = w.proxy(PROXY, PORT, Some(BASIC), site, echo());
    let d = run(&mut w, "GET", "https://site.test/", &via("Basic d3Jvbmc6d3Jvbmc="));
    assert_eq!(d.why, Why::Proxy(407));
    assert_eq!(d.result.unwrap_err(), ErrCode::Unavailable);
    assert_eq!(connects.borrow().len(), 1);
    assert!(log.borrow().is_empty());
}

#[test]
fn a_private_site_is_denied_before_the_proxy_is_asked() {
    let (mut w, ca) = world();
    let (site, _) = server_config(ca.server(&["inner.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let (_, connects) = w.proxy(PROXY, PORT, Some(BASIC), site, echo());
    let d = run(&mut w, "GET", "https://inner.test/", &via(BASIC));
    assert_eq!(d.why, Why::Denied);
    let id = 1;
    assert_eq!(w.start_with(id, "GET", "https://10.1.2.3/", &[], b"", 5_000, &via(BASIC)), Err(ErrCode::Denied));
    assert_eq!(w.start_with(id, "GET", "https://site.test:9/", &[], b"", 5_000, &via(BASIC)), Err(ErrCode::Denied));
    for _ in 0..50 {
        w.step();
    }
    assert!(connects.borrow().is_empty());
}

#[test]
fn a_private_proxy_or_one_that_is_not_there() {
    let (mut w, _) = world();
    let mut o = via(BASIC);
    o.via.as_mut().unwrap().addr = Ipv4Addr::new(10, 0, 0, 5);
    assert_eq!(w.start_with(1, "GET", "https://site.test/", &[], b"", 5_000, &o), Err(ErrCode::Denied));
    o.via.as_mut().unwrap().addr = Ipv4Addr::new(169, 254, 169, 254);
    assert_eq!(w.start_with(2, "GET", "https://site.test/", &[], b"", 5_000, &o), Err(ErrCode::Denied));
    // a host with nothing on the proxy's port: the connection is refused
    w.host(PROXY);
    let d = run(&mut w, "GET", "https://site.test/", &via(BASIC));
    assert_eq!(d.why, Why::Proxy(0));
    assert_eq!(d.result.unwrap_err(), ErrCode::Unavailable);
}

#[test]
fn a_redirect_through_the_proxy_is_checked_and_tunnelled_again() {
    let (mut w, ca) = world();
    w.name("other.test", [104, 16, 0, 10]);
    let (site, _) = server_config(ca.server(&["site.test", "other.test"], NOW_S - DAY, NOW_S + 30 * DAY), None);
    let h: Handler = Rc::new(|r: &SrvReq| {
        if r.line().starts_with("GET /go ") {
            Reply::Close(b"HTTP/1.1 302 Found\r\nLocation: https://other.test/end\r\nContent-Length: 0\r\n\r\n".to_vec())
        } else if r.line().starts_with("GET /inner ") {
            Reply::Close(b"HTTP/1.1 302 Found\r\nLocation: https://inner.test/\r\nContent-Length: 0\r\n\r\n".to_vec())
        } else {
            Reply::Close(ok_body(format!("{} host={}", r.line(), r.header("host").unwrap_or_default()).as_bytes()))
        }
    });
    let (_, connects) = w.proxy(PROXY, PORT, Some(BASIC), site, h);
    let d = run(&mut w, "GET", "https://site.test/go", &via(BASIC));
    assert_eq!(d.why, Why::Ok, "{d:?}");
    assert_eq!(body_text(&d), "GET /end HTTP/1.1 host=other.test");
    let lines: Vec<String> = connects.borrow().iter().map(|c| c.line().to_string()).collect();
    assert_eq!(lines, ["CONNECT site.test:443 HTTP/1.1", "CONNECT other.test:443 HTTP/1.1"]);
    // a hop to a private name is refused here, never asked of the proxy
    let d = run(&mut w, "GET", "https://site.test/inner", &via(BASIC));
    assert_eq!(d.why, Why::Denied);
    assert_eq!(connects.borrow().len(), 3);
}
